package provider

import (
	"context"
	"slices"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const rolePasswordAppliedKey = "role_password_applied_v1"

type roleResource struct{ accessResource }

type roleState struct {
	ID          types.String `tfsdk:"id"`
	Role        types.String `tfsdk:"role"`
	CanLogin    types.Bool   `tfsdk:"can_login"`
	IsSuperuser types.Bool   `tfsdk:"is_superuser"`
	MemberOf    types.List   `tfsdk:"member_of"`
	Password    types.String `tfsdk:"password"`
}

func NewRoleResource() resource.Resource { return &roleResource{} }

func (*roleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_role"
}

func (*roleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a database role, its login and superuser flags, and an optional password. Reports the direct memberships recorded by the database.",
		Attributes: map[string]schema.Attribute{
			"id":           idAttribute("Name of the database role."),
			"role":         identityAttribute("Name of the role to manage.", true),
			"password":     schema.StringAttribute{Description: "Password to set when creating the role or when this configured value changes. Omit to leave the database password unmanaged. The value is retained in Terraform state and cannot be read back from the database; out-of-band password changes are not detected.", Optional: true, Sensitive: true},
			"can_login":    schema.BoolAttribute{Description: "Whether the role can authenticate to the database.", Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"is_superuser": schema.BoolAttribute{Description: "Whether the role has superuser privileges.", Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
			"member_of":    schema.ListAttribute{Description: "Names of roles granted directly to this role.", Computed: true, ElementType: types.StringType},
		},
	}
}

func (r *roleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID == "" {
		resp.Diagnostics.AddError("Invalid role import ID", "Supply the name of the role.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *roleResource) refresh(ctx context.Context, name string, password types.String, state *tfsdk.State, diagnostics *diag.Diagnostics, afterWrite bool) {
	role, found, err := r.client.GetRole(ctx, name)
	if err != nil {
		diagnostics.AddError("Cannot read ScyllaDB role", err.Error())
		return
	}
	if !found {
		if afterWrite {
			diagnostics.AddError("Cannot confirm ScyllaDB role", "The role could not be read after the database accepted the write.")
			return
		}
		state.RemoveResource(ctx)
		return
	}
	members := append([]string{}, role.MemberOf...)
	slices.Sort(members)
	membership, d := types.ListValueFrom(ctx, types.StringType, members)
	diagnostics.Append(d...)
	if diagnostics.HasError() {
		return
	}
	diagnostics.Append(state.Set(ctx, &roleState{
		ID: types.StringValue(role.Name), Role: types.StringValue(role.Name),
		CanLogin: types.BoolValue(role.Login), IsSuperuser: types.BoolValue(role.Superuser), MemberOf: membership, Password: password,
	})...)
}

func (r *roleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data roleState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	applied, diagnostics := req.Private.GetKey(ctx, rolePasswordAppliedKey)
	resp.Diagnostics.Append(diagnostics...)
	if resp.Diagnostics.HasError() {
		return
	}
	if string(applied) != "true" {
		data.Password = types.StringNull()
	}
	r.refresh(ctx, data.name(), data.Password, &resp.State, &resp.Diagnostics, false)
}

func (m roleState) name() string {
	if name := m.ID.ValueString(); name != "" {
		return name
	}
	return m.Role.ValueString()
}

func (r *roleResource) apply(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diagnostics *diag.Diagnostics, write func(context.Context, cql.Role) error, previous *roleState, setPrivate func(context.Context, string, []byte) diag.Diagnostics) {
	var data roleState
	diagnostics.Append(plan.Get(ctx, &data)...)
	if diagnostics.HasError() {
		return
	}
	if data.Password.IsUnknown() {
		diagnostics.AddAttributeError(path.Root("password"), "Unknown role password", "The role password must be known before applying the resource.")
		return
	}
	role := cql.Role{Name: data.Role.ValueString(), Login: data.CanLogin.ValueBool(), Superuser: data.IsSuperuser.ValueBool()}
	if !data.Password.IsNull() && (previous == nil || !data.Password.Equal(previous.Password)) {
		password := data.Password.ValueString()
		role.Password = &password
	}
	if err := write(ctx, role); err != nil {
		diagnostics.AddError("Cannot write ScyllaDB role", err.Error())
		return
	}
	if role.Password != nil {
		diagnostics.Append(setPrivate(ctx, rolePasswordAppliedKey, []byte("true"))...)
	} else if previous != nil && !previous.Password.IsNull() && data.Password.IsNull() {
		diagnostics.Append(setPrivate(ctx, rolePasswordAppliedKey, nil)...)
	}
	// Retain the role identity if a successful CREATE is followed by a failed observation.
	data.ID = types.StringValue(role.Name)
	if data.MemberOf.IsUnknown() {
		data.MemberOf = types.ListNull(types.StringType)
	}
	diagnostics.Append(state.Set(ctx, &data)...)
	if diagnostics.HasError() {
		return
	}
	r.refresh(ctx, role.Name, data.Password, state, diagnostics, true)
}

func (r *roleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics, r.client.CreateRole, nil, resp.Private.SetKey)
}

func (r *roleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var previous roleState
	resp.Diagnostics.Append(req.State.Get(ctx, &previous)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics, r.client.UpdateRole, &previous, resp.Private.SetKey)
}

func (r *roleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data roleState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.client.DeleteRole(ctx, data.name()); err != nil {
		resp.Diagnostics.AddError("Cannot drop ScyllaDB role", err.Error())
	}
}
