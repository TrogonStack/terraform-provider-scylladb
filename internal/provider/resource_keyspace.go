package provider

import (
	"context"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

type keyspaceControl interface {
	GetKeyspace(context.Context, string) (cql.KeyspaceDefinition, bool, error)
	CreateKeyspace(context.Context, cql.KeyspaceDefinition) error
	UpdateKeyspace(context.Context, cql.KeyspaceDefinition) error
	DeleteKeyspace(context.Context, string) error
}

var (
	_ keyspaceControl                     = (*cql.Client)(nil)
	_ resource.ResourceWithConfigure      = (*keyspaceResource)(nil)
	_ resource.ResourceWithImportState    = (*keyspaceResource)(nil)
	_ resource.ResourceWithValidateConfig = (*keyspaceResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*keyspaceResource)(nil)
)

type keyspaceResource struct{ client keyspaceControl }

type keyspaceState struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Replication        types.Object `tfsdk:"replication"`
	DurableWrites      types.Bool   `tfsdk:"durable_writes"`
	Tablets            types.Object `tfsdk:"tablets"`
	DeletionProtection types.Bool   `tfsdk:"deletion_protection"`
}

type replicationState struct {
	Class             types.String `tfsdk:"class"`
	Datacenters       types.Map    `tfsdk:"datacenters"`
	ReplicationFactor types.Int64  `tfsdk:"replication_factor"`
}

type tabletsState struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

var replicationAttributeTypes = map[string]attr.Type{
	"class": types.StringType, "datacenters": types.MapType{ElemType: types.Int64Type}, "replication_factor": types.Int64Type,
}

var tabletsAttributeTypes = map[string]attr.Type{"enabled": types.BoolType}

func NewKeyspaceResource() resource.Resource { return &keyspaceResource{} }

func (*keyspaceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_keyspace"
}

func (*keyspaceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages a keyspace and its replication settings. Changing replication factors does not run database repair; complete the required repair procedure separately. Deletion is protected by default.",
		Attributes: map[string]schema.Attribute{
			"id":   idAttribute("Name of the keyspace."),
			"name": identityAttribute("Keyspace name, containing 1 to 48 ASCII letters, digits or underscores. System keyspaces cannot be managed.", true),
			"replication": schema.SingleNestedAttribute{
				Required:    true,
				Description: "Replication strategy and its factors. NetworkTopologyStrategy uses datacenters; SimpleStrategy uses replication_factor. Factors are positive 32-bit integers.",
				Attributes: map[string]schema.Attribute{
					"class":              schema.StringAttribute{Required: true, Description: "NetworkTopologyStrategy or SimpleStrategy. Prefer NetworkTopologyStrategy for production deployments."},
					"datacenters":        schema.MapAttribute{Optional: true, ElementType: types.Int64Type, Description: "Datacenter name to replication factor. Required only for NetworkTopologyStrategy."},
					"replication_factor": schema.Int64Attribute{Optional: true, Description: "Replication factor. Required only for SimpleStrategy."},
				},
			},
			"durable_writes": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), Description: "Whether writes use the commit log. Defaults to true."},
			"tablets": schema.SingleNestedAttribute{
				Optional: true, Computed: true,
				Description: "ScyllaDB tablet configuration. Omit on Cassandra or a database without tablet metadata. When omitted on ScyllaDB, the server's current setting is observed. Enablement cannot be changed on an existing keyspace. Tablet replication factors can change by one in one datacenter per update.",
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{Required: true, Description: "Whether the new keyspace uses tablets. Enabled tablets require NetworkTopologyStrategy."},
				},
			},
			"deletion_protection": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), Description: "Refuses keyspace deletion unless explicitly set to false and applied before destroy. Defaults to true, including after import."},
		},
	}
}

func (r *keyspaceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	client, ok := req.ProviderData.(keyspaceControl)
	if !ok {
		resp.Diagnostics.AddError("Invalid ScyllaDB client", "The configured provider did not supply a keyspace-management client.")
		return
	}
	r.client = client
}

func (*keyspaceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if err := cql.ValidateKeyspaceName(req.ID); err != nil {
		resp.Diagnostics.AddError("Invalid keyspace import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("deletion_protection"), true)...)
}

func (*keyspaceResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data keyspaceState
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	decodeKeyspace(ctx, data, &resp.Diagnostics, false)
}

func (*keyspaceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var desired, current keyspaceState
	resp.Diagnostics.Append(req.Plan.Get(ctx, &desired)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}
	next, nextKnown := decodeKeyspace(ctx, desired, &resp.Diagnostics, false)
	previous, previousKnown := decodeKeyspace(ctx, current, &resp.Diagnostics, false)
	if !nextKnown || !previousKnown || resp.Diagnostics.HasError() {
		return
	}
	if next.Name != previous.Name {
		return
	}
	if err := next.ValidateUpdate(previous); err != nil {
		resp.Diagnostics.AddError("Unsupported keyspace update", err.Error())
	}
}

func decodeKeyspace(ctx context.Context, data keyspaceState, diagnostics *diag.Diagnostics, requireKnown bool) (cql.KeyspaceDefinition, bool) {
	unknown := func() (cql.KeyspaceDefinition, bool) {
		if requireKnown {
			diagnostics.AddError("Unknown keyspace configuration", "The keyspace name, replication settings, durable_writes and any configured tablet setting must be known before writing.")
		}
		return cql.KeyspaceDefinition{}, false
	}
	if data.Name.IsUnknown() || data.Replication.IsUnknown() || data.DurableWrites.IsUnknown() {
		return unknown()
	}
	if data.Name.IsNull() || data.Replication.IsNull() {
		diagnostics.AddError("Incomplete keyspace configuration", "Supply a keyspace name and replication settings.")
		return cql.KeyspaceDefinition{}, false
	}
	var replication replicationState
	diagnostics.Append(data.Replication.As(ctx, &replication, basetypes.ObjectAsOptions{})...)
	if diagnostics.HasError() {
		return cql.KeyspaceDefinition{}, false
	}
	if replication.Class.IsUnknown() || replication.Datacenters.IsUnknown() || replication.ReplicationFactor.IsUnknown() {
		return unknown()
	}
	if replication.Class.ValueString() == cql.NetworkTopologyStrategy && !replication.ReplicationFactor.IsNull() {
		diagnostics.AddAttributeError(path.Root("replication").AtName("replication_factor"), "Conflicting replication option", "Omit replication_factor when using NetworkTopologyStrategy.")
		return cql.KeyspaceDefinition{}, false
	}
	if replication.Class.ValueString() == cql.SimpleStrategy && !replication.Datacenters.IsNull() {
		diagnostics.AddAttributeError(path.Root("replication").AtName("datacenters"), "Conflicting replication option", "Omit datacenters when using SimpleStrategy.")
		return cql.KeyspaceDefinition{}, false
	}
	for _, value := range replication.Datacenters.Elements() {
		if value.IsUnknown() {
			return unknown()
		}
		if value.IsNull() {
			diagnostics.AddAttributeError(path.Root("replication").AtName("datacenters"), "Invalid replication factor", "Datacenter replication factors cannot be null.")
			return cql.KeyspaceDefinition{}, false
		}
	}
	definition := cql.KeyspaceDefinition{Name: data.Name.ValueString(), DurableWrites: true, Replication: cql.Replication{Class: replication.Class.ValueString(), ReplicationFactor: replication.ReplicationFactor.ValueInt64()}}
	if !data.DurableWrites.IsNull() {
		definition.DurableWrites = data.DurableWrites.ValueBool()
	}
	if !replication.Datacenters.IsNull() {
		diagnostics.Append(replication.Datacenters.ElementsAs(ctx, &definition.Replication.Datacenters, false)...)
	}
	if !data.Tablets.IsNull() && !data.Tablets.IsUnknown() {
		var tablets tabletsState
		diagnostics.Append(data.Tablets.As(ctx, &tablets, basetypes.ObjectAsOptions{})...)
		if tablets.Enabled.IsUnknown() {
			return unknown()
		}
		if tablets.Enabled.IsNull() {
			diagnostics.AddAttributeError(path.Root("tablets").AtName("enabled"), "Missing tablet enablement", "Set enabled when configuring tablets.")
			return cql.KeyspaceDefinition{}, false
		}
		enabled := tablets.Enabled.ValueBool()
		definition.Tablets = &enabled
	}
	if diagnostics.HasError() {
		return cql.KeyspaceDefinition{}, false
	}
	if err := definition.Validate(); err != nil {
		diagnostics.AddError("Invalid keyspace configuration", err.Error())
		return cql.KeyspaceDefinition{}, false
	}
	return definition, true
}

func encodeKeyspace(ctx context.Context, definition cql.KeyspaceDefinition, data *keyspaceState, diagnostics *diag.Diagnostics) {
	datacenters := types.MapNull(types.Int64Type)
	factor := types.Int64Null()
	if definition.Replication.Class == cql.NetworkTopologyStrategy {
		var d diag.Diagnostics
		datacenters, d = types.MapValueFrom(ctx, types.Int64Type, definition.Replication.Datacenters)
		diagnostics.Append(d...)
	} else {
		factor = types.Int64Value(definition.Replication.ReplicationFactor)
	}
	var d diag.Diagnostics
	data.Replication, d = types.ObjectValueFrom(ctx, replicationAttributeTypes, replicationState{Class: types.StringValue(definition.Replication.Class), Datacenters: datacenters, ReplicationFactor: factor})
	diagnostics.Append(d...)
	data.Tablets = types.ObjectNull(tabletsAttributeTypes)
	if definition.Tablets != nil {
		data.Tablets, d = types.ObjectValueFrom(ctx, tabletsAttributeTypes, tabletsState{Enabled: types.BoolValue(*definition.Tablets)})
		diagnostics.Append(d...)
	}
	data.ID, data.Name = types.StringValue(definition.Name), types.StringValue(definition.Name)
	data.DurableWrites = types.BoolValue(definition.DurableWrites)
	if data.DeletionProtection.IsNull() || data.DeletionProtection.IsUnknown() {
		data.DeletionProtection = types.BoolValue(true)
	}
}

func (data keyspaceState) name() string {
	if name := data.ID.ValueString(); name != "" {
		return name
	}
	return data.Name.ValueString()
}

func (r *keyspaceResource) refresh(ctx context.Context, data keyspaceState, state *tfsdk.State, diagnostics *diag.Diagnostics, afterWrite bool) {
	definition, found, err := r.client.GetKeyspace(ctx, data.name())
	if err != nil {
		diagnostics.AddError("Cannot read ScyllaDB keyspace", err.Error())
		return
	}
	if !found {
		if afterWrite {
			diagnostics.AddError("Cannot confirm ScyllaDB keyspace", "The keyspace could not be read after the database accepted the write.")
			return
		}
		state.RemoveResource(ctx)
		return
	}
	encodeKeyspace(ctx, definition, &data, diagnostics)
	if !diagnostics.HasError() {
		diagnostics.Append(state.Set(ctx, data)...)
	}
}

func (r *keyspaceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data keyspaceState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if !resp.Diagnostics.HasError() {
		r.refresh(ctx, data, &resp.State, &resp.Diagnostics, false)
	}
}

func (r *keyspaceResource) apply(ctx context.Context, plan tfsdk.Plan, state *tfsdk.State, diagnostics *diag.Diagnostics, write func(context.Context, cql.KeyspaceDefinition) error) {
	var data keyspaceState
	diagnostics.Append(plan.Get(ctx, &data)...)
	if diagnostics.HasError() {
		return
	}
	definition, known := decodeKeyspace(ctx, data, diagnostics, true)
	if !known || diagnostics.HasError() {
		return
	}
	if err := write(ctx, definition); err != nil {
		diagnostics.AddError("Cannot write ScyllaDB keyspace", err.Error())
		return
	}
	data.ID = types.StringValue(definition.Name)
	if data.Tablets.IsUnknown() {
		data.Tablets = types.ObjectNull(tabletsAttributeTypes)
	}
	diagnostics.Append(state.Set(ctx, data)...)
	if !diagnostics.HasError() {
		r.refresh(ctx, data, state, diagnostics, true)
	}
}

func (r *keyspaceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics, r.client.CreateKeyspace)
}

func (r *keyspaceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Plan, &resp.State, &resp.Diagnostics, r.client.UpdateKeyspace)
}

func (r *keyspaceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data keyspaceState
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if data.DeletionProtection.IsNull() || data.DeletionProtection.IsUnknown() || data.DeletionProtection.ValueBool() {
		resp.Diagnostics.AddError("Keyspace deletion is protected", "Set deletion_protection to false and apply that change before destroying this keyspace.")
		return
	}
	if err := r.client.DeleteKeyspace(ctx, data.name()); err != nil {
		resp.Diagnostics.AddError("Cannot drop ScyllaDB keyspace", err.Error())
	}
}
