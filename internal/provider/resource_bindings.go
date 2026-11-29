package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type bindingsResource struct {
	accessResource
	kind string
}

type bindingEntry struct {
	Role       types.String `tfsdk:"role"`
	Privileges types.Set    `tfsdk:"privileges"`
}

var bindingType = types.ObjectType{AttrTypes: map[string]attr.Type{"role": types.StringType, "privileges": types.SetType{ElemType: types.StringType}}}

func NewKeyspaceGrantsResource() resource.Resource { return &bindingsResource{kind: cql.Keyspace} }
func NewTableGrantsResource() resource.Resource    { return &bindingsResource{kind: cql.Table} }

func (r *bindingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + strings.ToLower(r.kind) + "_grants"
}

func (r *bindingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attributes := map[string]schema.Attribute{
		"id":       idAttribute("Name of the keyspace, or keyspace.table for a table."),
		"keyspace": identityAttribute("Name of the keyspace.", true),
	}
	if r.kind == cql.Table {
		attributes["table"] = identityAttribute("Name of the table in the keyspace.", true)
	}
	resp.Schema = schema.Schema{
		Description: "Manages all direct grants on this " + strings.ToLower(r.kind) + ". Omit grant blocks to revoke all direct grants on this resource. Inherited permissions are outside its scope.",
		Attributes:  attributes,
		Blocks: map[string]schema.Block{
			"grant": schema.SetNestedBlock{
				Description: "Direct privileges for one role. Each role can appear once.",
				NestedObject: schema.NestedBlockObject{Attributes: map[string]schema.Attribute{
					"role":       schema.StringAttribute{Description: "Role that receives these privileges.", Required: true},
					"privileges": schema.SetAttribute{Description: "Nonempty set of uppercase CQL privileges.", Required: true, ElementType: types.StringType},
				}},
			},
		},
	}
}

func bindingID(target cql.Target) string {
	if target.Kind == cql.Table {
		return target.Keyspace + "." + target.Table
	}
	return target.Keyspace
}

func validateBindingTarget(target cql.Target) error {
	if target.Kind == cql.Table && strings.Contains(target.Keyspace+target.Table, ".") {
		return errors.New("table grants require keyspace and table names without periods")
	}
	return target.Validate()
}

func (r *bindingsResource) parseID(id string) (cql.Target, error) {
	t := cql.Target{Kind: r.kind, Keyspace: id}
	if r.kind == cql.Table {
		var found bool
		t.Keyspace, t.Table, found = strings.Cut(id, ".")
		if !found {
			return t, errors.New("expected keyspace.table")
		}
	}
	return t, validateBindingTarget(t)
}

type attributeReader interface {
	GetAttribute(context.Context, path.Path, any) diag.Diagnostics
}

func (r *bindingsResource) target(ctx context.Context, source attributeReader, diagnostics *diag.Diagnostics) (cql.Target, bool) {
	var keyspace, table types.String
	diagnostics.Append(source.GetAttribute(ctx, path.Root("keyspace"), &keyspace)...)
	if r.kind == cql.Table {
		diagnostics.Append(source.GetAttribute(ctx, path.Root("table"), &table)...)
	}
	target := cql.Target{Kind: r.kind, Keyspace: keyspace.ValueString(), Table: table.ValueString()}
	if diagnostics.HasError() || keyspace.IsUnknown() || table.IsUnknown() {
		return target, false
	}
	return target, true
}

func (r *bindingsResource) stateTarget(ctx context.Context, source tfsdk.State, diagnostics *diag.Diagnostics) cql.Target {
	var id types.String
	diagnostics.Append(source.GetAttribute(ctx, path.Root("id"), &id)...)
	if diagnostics.HasError() {
		return cql.Target{}
	}
	if id.ValueString() != "" {
		t, err := r.parseID(id.ValueString())
		if err != nil {
			diagnostics.AddError("Invalid grant collection ID", err.Error())
		}
		return t
	}
	target, known := r.target(ctx, source, diagnostics)
	if !known && !diagnostics.HasError() {
		diagnostics.AddError("Unknown grant collection identity", "The grant target must be known before refresh or deletion.")
	}
	if err := validateBindingTarget(target); err != nil {
		diagnostics.AddError("Invalid grant collection identity", err.Error())
	}
	return target
}

func writeBindingTarget(ctx context.Context, target cql.Target, state *tfsdk.State, diagnostics *diag.Diagnostics) {
	diagnostics.Append(state.SetAttribute(ctx, path.Root("id"), bindingID(target))...)
	diagnostics.Append(state.SetAttribute(ctx, path.Root("keyspace"), target.Keyspace)...)
	if target.Kind == cql.Table {
		diagnostics.Append(state.SetAttribute(ctx, path.Root("table"), target.Table)...)
	}
}

func (r *bindingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	target, err := r.parseID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid grant collection import ID", err.Error())
		return
	}
	writeBindingTarget(ctx, target, &resp.State, &resp.Diagnostics)
}

func decodeBindings(ctx context.Context, set types.Set, target cql.Target, diagnostics *diag.Diagnostics) (map[string][]string, bool) {
	bindings := map[string][]string{}
	if set.IsNull() {
		return bindings, true
	}
	if set.IsUnknown() {
		return nil, false
	}
	var entries []bindingEntry
	for _, v := range set.Elements() {
		if v.IsUnknown() {
			return nil, false
		}
	}
	diagnostics.Append(set.ElementsAs(ctx, &entries, false)...)
	if diagnostics.HasError() {
		return nil, false
	}
	for _, entry := range entries {
		if entry.Role.IsUnknown() || entry.Privileges.IsUnknown() {
			return nil, false
		}
		role := entry.Role.ValueString()
		if role == "" || len(entry.Privileges.Elements()) == 0 {
			diagnostics.AddError("Invalid grant block", "Each grant must identify a role and at least one privilege. Omit the block to remove the role's direct grants.")
			return nil, false
		}
		if _, exists := bindings[role]; exists {
			diagnostics.AddError("Duplicate grant role", fmt.Sprintf("Combine privileges for role %q in one grant block.", role))
			return nil, false
		}
		for _, v := range entry.Privileges.Elements() {
			if v.IsUnknown() {
				return nil, false
			}
		}
		var privileges []string
		diagnostics.Append(entry.Privileges.ElementsAs(ctx, &privileges, false)...)
		if diagnostics.HasError() {
			return nil, false
		}
		for _, privilege := range privileges {
			if err := target.ValidatePrivilege(privilege); err != nil {
				diagnostics.AddError("Invalid grant privilege", err.Error())
				return nil, false
			}
		}
		bindings[role] = privileges
	}
	return bindings, true
}

func encodeBindings(ctx context.Context, bindings map[string][]string, diagnostics *diag.Diagnostics) types.Set {
	entries := make([]bindingEntry, 0, len(bindings))
	for role, privileges := range bindings {
		values, d := types.SetValueFrom(ctx, types.StringType, privileges)
		diagnostics.Append(d...)
		entries = append(entries, bindingEntry{Role: types.StringValue(role), Privileges: values})
	}
	values, d := types.SetValueFrom(ctx, bindingType, entries)
	diagnostics.Append(d...)
	return values
}

func (r *bindingsResource) desired(ctx context.Context, src attributeReader, diagnostics *diag.Diagnostics) (cql.Target, types.Set, map[string][]string, bool) {
	target, ok := r.target(ctx, src, diagnostics)
	var set types.Set
	if !ok {
		return target, set, nil, false
	}
	if err := validateBindingTarget(target); err != nil {
		diagnostics.AddError("Invalid grant collection target", err.Error())
		return target, set, nil, false
	}
	diagnostics.Append(src.GetAttribute(ctx, path.Root("grant"), &set)...)
	if diagnostics.HasError() {
		return target, set, nil, false
	}
	bindings, known := decodeBindings(ctx, set, target, diagnostics)
	return target, set, bindings, known
}

func (r *bindingsResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	r.desired(ctx, req.Config, &resp.Diagnostics)
}

func (r *bindingsResource) exists(ctx context.Context, target cql.Target, diagnostics *diag.Diagnostics) bool {
	exists, err := r.client.TargetExists(ctx, target)
	if err != nil {
		diagnostics.AddError("Cannot check ScyllaDB grant target", err.Error())
		return false
	}
	return exists
}

func (r *bindingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	target := r.stateTarget(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.exists(ctx, target, &resp.Diagnostics) {
		if !resp.Diagnostics.HasError() {
			resp.State.RemoveResource(ctx)
		}
		return
	}
	bindings, err := r.client.GetBindings(ctx, target)
	if err != nil {
		resp.Diagnostics.AddError("Cannot read ScyllaDB grants", err.Error())
		return
	}
	var prior types.Set
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("grant"), &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.preservePermissionGroups(ctx, target, prior, bindings, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	values := encodeBindings(ctx, bindings, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	writeBindingTarget(ctx, target, &resp.State, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("grant"), values)...)
}

func (r *bindingsResource) preservePermissionGroups(ctx context.Context, target cql.Target, prior types.Set, actual map[string][]string, diagnostics *diag.Diagnostics) {
	if prior.IsNull() || prior.IsUnknown() {
		return
	}
	var entries []bindingEntry
	diagnostics.Append(prior.ElementsAs(ctx, &entries, false)...)
	if diagnostics.HasError() {
		return
	}
	for _, entry := range entries {
		var privileges []string
		diagnostics.Append(entry.Privileges.ElementsAs(ctx, &privileges, false)...)
		if diagnostics.HasError() {
			return
		}
		current, exists := actual[entry.Role.ValueString()]
		if !exists || !slices.Contains(privileges, cql.AllPermissions) {
			continue
		}
		expanded, err := r.client.ExpandPrivileges(ctx, target, privileges)
		if err != nil {
			diagnostics.AddError("Cannot compare ScyllaDB permission group", err.Error())
			return
		}
		sorted := slices.Clone(current)
		slices.Sort(sorted)
		if slices.Equal(sorted, expanded) {
			actual[entry.Role.ValueString()] = privileges
		}
	}
}

func (r *bindingsResource) apply(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diagnostics *diag.Diagnostics) {
	target, grants, bindings, known := r.desired(ctx, plan, diagnostics)
	if !known {
		if !diagnostics.HasError() {
			diagnostics.AddError("Unknown ScyllaDB grants", "All roles, privileges, and target names must be known before apply.")
		}
		return
	}
	if !r.exists(ctx, target, diagnostics) {
		if !diagnostics.HasError() {
			diagnostics.AddError("Missing ScyllaDB grant target", "Create the keyspace or table before applying grants.")
		}
		return
	}
	if err := r.client.ReconcileBindings(ctx, target, bindings); err != nil {
		diagnostics.AddError("Cannot reconcile ScyllaDB grants", err.Error())
		return
	}
	writeBindingTarget(ctx, target, state, diagnostics)
	diagnostics.Append(state.SetAttribute(ctx, path.Root("grant"), grants)...)
}

func (r *bindingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

func (r *bindingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

func (r *bindingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	target := r.stateTarget(ctx, req.State, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !r.exists(ctx, target, &resp.Diagnostics) {
		return
	}
	if err := r.client.ReconcileBindings(ctx, target, map[string][]string{}); err != nil {
		resp.Diagnostics.AddError("Cannot remove ScyllaDB grants", err.Error())
	}
}
