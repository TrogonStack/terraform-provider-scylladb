package provider

import (
	"context"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

type databaseProvider struct{ version string }

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &databaseProvider{version: version} }
}

func (p *databaseProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "scylladb"
	resp.Version = p.version
}

func (*databaseProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage CQL roles and direct permissions on Apache Cassandra and ScyllaDB using a client certificate.",
		Attributes: map[string]schema.Attribute{
			"host":         schema.StringAttribute{Required: true, MarkdownDescription: "CQL contact point with its TLS port. The server certificate must cover this hostname or IP address."},
			"ca_cert_file": schema.StringAttribute{Required: true, MarkdownDescription: "Path to the PEM trust bundle for the database server."},
			"auth_tls": schema.SingleNestedAttribute{Required: true, MarkdownDescription: "Client identity for mutual TLS.", Attributes: map[string]schema.Attribute{
				"cert_file": schema.StringAttribute{Required: true, MarkdownDescription: "Path to the PEM client certificate chain."},
				"key_file":  schema.StringAttribute{Required: true, MarkdownDescription: "Path to its PEM private key."},
			}},
			"system_auth_keyspace": schema.StringAttribute{Optional: true, MarkdownDescription: "Keyspace containing the database authorization tables. Defaults to `system` for ScyllaDB. Set to `system_auth` for Apache Cassandra."},
		},
	}
}

type connectionModel struct {
	Host     types.String `tfsdk:"host"`
	CA       types.String `tfsdk:"ca_cert_file"`
	Identity types.Object `tfsdk:"auth_tls"`
	Keyspace types.String `tfsdk:"system_auth_keyspace"`
}

type certificateModel struct {
	Certificate types.String `tfsdk:"cert_file"`
	Key         types.String `tfsdk:"key_file"`
}

func (*databaseProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var connection connectionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &connection)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if connection.Host.IsUnknown() || connection.CA.IsUnknown() || connection.Identity.IsUnknown() || connection.Keyspace.IsUnknown() {
		resp.Diagnostics.AddError("Incomplete database configuration", "The host, trust bundle, client identity and authorization keyspace must be known before connecting.")
		return
	}
	var identity certificateModel
	resp.Diagnostics.Append(connection.Identity.As(ctx, &identity, basetypes.ObjectAsOptions{})...)
	if resp.Diagnostics.HasError() {
		return
	}
	if identity.Certificate.IsUnknown() || identity.Key.IsUnknown() {
		resp.Diagnostics.AddError("Incomplete client identity", "Both the certificate and private key paths must be known before connecting.")
		return
	}
	session, err := cql.Open(ctx, cql.Config{
		Host: connection.Host.ValueString(), CAFile: connection.CA.ValueString(), CertFile: identity.Certificate.ValueString(),
		KeyFile: identity.Key.ValueString(), SystemAuthKeyspace: connection.Keyspace.ValueString(),
	})
	if err != nil {
		resp.Diagnostics.AddError("Could not establish a CQL session", err.Error())
		return
	}
	resp.ResourceData = session
}

func (*databaseProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

func (*databaseProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewRoleResource, NewGrantResource, NewKeyspaceGrantsResource, NewTableGrantsResource}
}
