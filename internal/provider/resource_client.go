package provider

import (
	"context"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type accessControl interface {
	GetRole(context.Context, string) (cql.Role, bool, error)
	CreateRole(context.Context, cql.Role) error
	UpdateRole(context.Context, cql.Role) error
	DeleteRole(context.Context, string) error
	ListGrants(context.Context, string, cql.Target) ([]string, error)
	ExpandPrivileges(context.Context, cql.Target, []string) ([]string, error)
	Grant(context.Context, cql.Grant) error
	Revoke(context.Context, cql.Grant) error
	TargetExists(context.Context, cql.Target) (bool, error)
	GetBindings(context.Context, cql.Target) (map[string][]string, error)
	ReconcileBindings(context.Context, cql.Target, map[string][]string) error
}

var _ accessControl = (*cql.Client)(nil)

type accessResource struct {
	client accessControl
}

func (r *accessResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(accessControl)
	if !ok {
		resp.Diagnostics.AddError("Invalid ScyllaDB client", "The configured provider did not supply a CQL access-control client.")
		return
	}
	r.client = client
}

func identityAttribute(description string, required bool) schema.StringAttribute {
	return schema.StringAttribute{
		Description:   description,
		Required:      required,
		Optional:      !required,
		PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
	}
}

func idAttribute(description string) schema.StringAttribute {
	return schema.StringAttribute{Description: description, Computed: true}
}

func nullableString(value string) types.String {
	if value == "" {
		return types.StringNull()
	}
	return types.StringValue(value)
}
