package provider

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type grantResource struct{ accessResource }

type grantState struct {
	ID           types.String `tfsdk:"id"`
	RoleName     types.String `tfsdk:"role_name"`
	Privilege    types.String `tfsdk:"privilege"`
	ResourceType types.String `tfsdk:"resource_type"`
	Keyspace     types.String `tfsdk:"keyspace"`
	Identifier   types.String `tfsdk:"identifier"`
	Permissions  types.List   `tfsdk:"permissions"`
}

func NewGrantResource() resource.Resource { return &grantResource{} }

func (*grantResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_grant"
}

func (*grantResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages one direct privilege for a role on a database resource.",
		Attributes: map[string]schema.Attribute{
			"id":            idAttribute("Grant identity in role|privilege|resource_type|keyspace|identifier format. Unused trailing fields are empty."),
			"role_name":     identityAttribute("Role receiving the privilege.", true),
			"privilege":     identityAttribute("Uppercase CQL privilege to grant.", true),
			"resource_type": identityAttribute("CQL resource scope: ALL KEYSPACES, KEYSPACE, or TABLE.", true),
			"keyspace":      identityAttribute("Keyspace containing the resource. Required for KEYSPACE and TABLE.", false),
			"identifier":    identityAttribute("Table name when the scope is TABLE.", false),
			"permissions":   schema.ListAttribute{Description: "Direct permissions held by the role on this exact resource.", Computed: true, ElementType: types.StringType},
		},
	}
}

func (m grantState) grant() (cql.Grant, error) {
	g := cql.Grant{Role: m.RoleName.ValueString(), Privilege: m.Privilege.ValueString(), Target: cql.Target{Kind: m.ResourceType.ValueString(), Keyspace: m.Keyspace.ValueString(), Table: m.Identifier.ValueString()}}
	if g.Role == "" {
		return g, errors.New("role_name must contain a role name")
	}
	if strings.ContainsAny(g.Role+g.Target.Keyspace+g.Target.Table, "|") {
		return g, errors.New("role, keyspace, and table names in a grant may not contain the import ID separator |")
	}
	if err := g.Target.Validate(); err != nil {
		return g, err
	}
	return g, g.Target.ValidatePrivilege(g.Privilege)
}

func grantID(g cql.Grant) string {
	return strings.Join([]string{g.Role, g.Privilege, g.Target.Kind, g.Target.Keyspace, g.Target.Table}, "|")
}

func parseGrantID(id string) (grantState, error) {
	parts := strings.Split(id, "|")
	if len(parts) != 5 {
		return grantState{}, errors.New("expected role|privilege|resource_type|keyspace|identifier, including separators for empty fields")
	}
	data := grantState{ID: types.StringValue(id), RoleName: types.StringValue(parts[0]), Privilege: types.StringValue(parts[1]), ResourceType: types.StringValue(parts[2]), Keyspace: nullableString(parts[3]), Identifier: nullableString(parts[4]), Permissions: types.ListNull(types.StringType)}
	_, err := data.grant()
	return data, err
}

func (*grantResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data grantState
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() || data.RoleName.IsUnknown() || data.Privilege.IsUnknown() || data.ResourceType.IsUnknown() || data.Keyspace.IsUnknown() || data.Identifier.IsUnknown() {
		return
	}
	if _, err := data.grant(); err != nil {
		resp.Diagnostics.AddError("Invalid ScyllaDB grant", err.Error())
	}
}

func (*grantResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	data, err := parseGrantID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid grant import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *grantResource) refresh(ctx context.Context, data grantState, g cql.Grant, state *tfsdk.State, diagnostics *diag.Diagnostics, afterWrite bool) {
	privileges, err := r.client.ListGrants(ctx, g.Role, g.Target)
	if err != nil {
		diagnostics.AddError("Cannot list ScyllaDB permissions", err.Error())
		return
	}
	required, err := r.client.ExpandPrivileges(ctx, g.Target, []string{g.Privilege})
	if err != nil {
		diagnostics.AddError("Cannot resolve ScyllaDB privilege", err.Error())
		return
	}
	missing := len(required) == 0 || slices.ContainsFunc(required, func(p string) bool { return !slices.Contains(privileges, p) })
	if missing {
		if afterWrite {
			diagnostics.AddError("Cannot confirm ScyllaDB grant", "The requested privilege is missing after the database accepted the write.")
			return
		}
		state.RemoveResource(ctx)
		return
	}
	slices.Sort(privileges)
	permissions, d := types.ListValueFrom(ctx, types.StringType, privileges)
	diagnostics.Append(d...)
	if diagnostics.HasError() {
		return
	}
	data.ID = types.StringValue(grantID(g))
	data.Permissions = permissions
	diagnostics.Append(state.Set(ctx, &data)...)
}

func (m grantState) identity() (grantState, cql.Grant, error) {
	g, err := m.grant()
	id := m.ID.ValueString()
	if id == "" || (err == nil && id == grantID(g)) {
		return m, g, err
	}
	m, err = parseGrantID(id)
	if err != nil {
		return m, cql.Grant{}, err
	}
	g, err = m.grant()
	return m, g, err
}

func (r *grantResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data grantState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	data, g, err := data.identity()
	if err != nil {
		resp.Diagnostics.AddError("Invalid grant identity", err.Error())
		return
	}
	r.refresh(ctx, data, g, &resp.State, &resp.Diagnostics, false)
}

func (r *grantResource) apply(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diagnostics *diag.Diagnostics) {
	var data grantState
	diagnostics.Append(plan.Get(ctx, &data)...)
	if diagnostics.HasError() {
		return
	}
	g, err := data.grant()
	if err != nil {
		diagnostics.AddError("Invalid grant configuration", err.Error())
		return
	}
	if err = r.client.Grant(ctx, g); err != nil {
		diagnostics.AddError("Cannot grant ScyllaDB privilege", err.Error())
		return
	}
	r.refresh(ctx, data, g, state, diagnostics, true)
}

func (r *grantResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

func (r *grantResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics)
}

func (r *grantResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data grantState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, g, err := data.identity()
	if err != nil {
		resp.Diagnostics.AddError("Invalid grant identity", err.Error())
		return
	}
	if err := r.client.Revoke(ctx, g); err != nil {
		resp.Diagnostics.AddError("Cannot revoke ScyllaDB privilege", err.Error())
	}
}
