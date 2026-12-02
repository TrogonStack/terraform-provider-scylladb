package provider

import (
	"context"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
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
		MarkdownDescription: "Manage keyspaces, CQL roles, role passwords and direct permissions on Apache Cassandra and ScyllaDB using certificate or password authentication over verified TLS.",
		Attributes: map[string]schema.Attribute{
			"host":         schema.StringAttribute{Required: true, MarkdownDescription: "CQL contact point with its TLS port. The server certificate must cover this hostname or IP address."},
			"ca_cert_file": schema.StringAttribute{Required: true, MarkdownDescription: "Path to the PEM trust bundle for the database server."},
			"auth_mode":    schema.StringAttribute{Optional: true, MarkdownDescription: "CQL authentication mode: `certificate` (default) or `password`. TLS and server verification are always required."},
			"auth_password": schema.SingleNestedAttribute{Optional: true, Sensitive: true, MarkdownDescription: "File-backed login credentials. Required only for password authentication.", Attributes: map[string]schema.Attribute{
				"username_file":          schema.StringAttribute{Required: true, MarkdownDescription: "Path to the UTF-8 username file. Contents are used unchanged."},
				"password_file":          schema.StringAttribute{Required: true, MarkdownDescription: "Path to the private UTF-8 password file. Contents are used unchanged."},
				"rotation_password_file": schema.StringAttribute{Optional: true, MarkdownDescription: "Explicit recovery credential for interrupted password rotation. Retried once for the same username only after the verified TLS endpoint negotiates password authentication and rejects the current credentials. Network, TLS and authentication-mode failures never use it. Keep separate from password_file."},
			}},
			"auth_tls": schema.SingleNestedAttribute{Optional: true, MarkdownDescription: "TLS client certificate and private key. Required for certificate authentication; optional for password authentication when the server also requires mutual TLS.", Attributes: map[string]schema.Attribute{
				"cert_file": schema.StringAttribute{Required: true, MarkdownDescription: "Path to the PEM client certificate chain."},
				"key_file":  schema.StringAttribute{Required: true, MarkdownDescription: "Path to its PEM private key."},
			}},
			"system_auth_keyspace": schema.StringAttribute{Optional: true, MarkdownDescription: "Keyspace containing the database authorization tables. Defaults to `system` for ScyllaDB. Set to `system_auth` for Apache Cassandra."},
		},
	}
}

type connectionModel struct {
	AuthMode types.String `tfsdk:"auth_mode"`
	Password types.Object `tfsdk:"auth_password"`
	Host     types.String `tfsdk:"host"`
	CA       types.String `tfsdk:"ca_cert_file"`
	Identity types.Object `tfsdk:"auth_tls"`
	Keyspace types.String `tfsdk:"system_auth_keyspace"`
}

type certificateModel struct {
	Certificate types.String `tfsdk:"cert_file"`
	Key         types.String `tfsdk:"key_file"`
}

type passwordModel struct {
	Username         types.String `tfsdk:"username_file"`
	Password         types.String `tfsdk:"password_file"`
	RotationPassword types.String `tfsdk:"rotation_password_file"`
}

var _ provider.ProviderWithValidateConfig = (*databaseProvider)(nil)

func (*databaseProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	var connection connectionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &connection)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, diagnostics := authenticationConfig(ctx, connection, false)
	resp.Diagnostics.Append(diagnostics...)
}

func (*databaseProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var connection connectionModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &connection)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if connection.Host.IsUnknown() || connection.CA.IsUnknown() || connection.Keyspace.IsUnknown() {
		resp.Diagnostics.AddError("Incomplete database configuration", "The host, trust bundle and authorization keyspace must be known before connecting.")
		return
	}
	configuration, diagnostics := authenticationConfig(ctx, connection, true)
	resp.Diagnostics.Append(diagnostics...)
	if resp.Diagnostics.HasError() {
		return
	}
	session, err := cql.Open(ctx, configuration)
	if err != nil {
		resp.Diagnostics.AddError("Could not establish a CQL session", err.Error())
		return
	}
	resp.ResourceData = session
}

func authenticationConfig(ctx context.Context, connection connectionModel, requireKnown bool) (cql.Config, diag.Diagnostics) {
	cfg := cql.Config{Host: connection.Host.ValueString(), CAFile: connection.CA.ValueString(), SystemAuthKeyspace: connection.Keyspace.ValueString()}
	var diagnostics diag.Diagnostics
	if connection.AuthMode.IsUnknown() {
		if requireKnown {
			diagnostics.AddAttributeError(path.Root("auth_mode"), "Unknown authentication mode", "The authentication mode must be known before connecting.")
		}
		return cfg, diagnostics
	}
	mode := cql.AuthenticationMode(connection.AuthMode.ValueString())
	if connection.AuthMode.IsNull() {
		mode = cql.AuthenticationCertificate
	}
	if mode != cql.AuthenticationCertificate && mode != cql.AuthenticationPassword {
		diagnostics.AddAttributeError(path.Root("auth_mode"), "Invalid authentication mode", "Choose certificate or password authentication.")
		return cfg, diagnostics
	}
	cfg.AuthMode = mode
	if connection.Identity.IsUnknown() || connection.Password.IsUnknown() {
		if requireKnown {
			diagnostics.AddError("Unknown authentication configuration", "Authentication configuration must be known before connecting.")
		}
		return cfg, diagnostics
	}
	if mode == cql.AuthenticationCertificate {
		if connection.Identity.IsNull() {
			diagnostics.AddAttributeError(path.Root("auth_tls"), "Missing client certificate", "Certificate authentication requires auth_tls with certificate and private key paths.")
		}
		if !connection.Password.IsNull() {
			diagnostics.AddAttributeError(path.Root("auth_password"), "Conflicting authentication credentials", "Password credentials may only be configured with auth_mode set to password.")
		}
	} else if connection.Password.IsNull() {
		diagnostics.AddAttributeError(path.Root("auth_password"), "Missing password credentials", "Password authentication requires auth_password with username_file and password_file.")
	}
	checkPath := func(value types.String, attribute path.Path) bool {
		if value.IsUnknown() {
			if requireKnown {
				diagnostics.AddAttributeError(attribute, "Unknown credential file", "Credential file paths must be known before connecting.")
			}
			return false
		}
		if value.IsNull() || value.ValueString() == "" {
			diagnostics.AddAttributeError(attribute, "Missing credential file", "A nonempty credential file path is required.")
			return false
		}
		return true
	}
	if !connection.Identity.IsNull() {
		var identity certificateModel
		diagnostics.Append(connection.Identity.As(ctx, &identity, basetypes.ObjectAsOptions{})...)
		if diagnostics.HasError() {
			return cfg, diagnostics
		}
		if checkPath(identity.Certificate, path.Root("auth_tls").AtName("cert_file")) {
			cfg.CertFile = identity.Certificate.ValueString()
		}
		if checkPath(identity.Key, path.Root("auth_tls").AtName("key_file")) {
			cfg.KeyFile = identity.Key.ValueString()
		}
	}
	if !connection.Password.IsNull() {
		var login passwordModel
		diagnostics.Append(connection.Password.As(ctx, &login, basetypes.ObjectAsOptions{})...)
		if diagnostics.HasError() {
			return cfg, diagnostics
		}
		if checkPath(login.Username, path.Root("auth_password").AtName("username_file")) {
			cfg.UsernameFile = login.Username.ValueString()
		}
		if checkPath(login.Password, path.Root("auth_password").AtName("password_file")) {
			cfg.PasswordFile = login.Password.ValueString()
		}
		if !login.RotationPassword.IsNull() && checkPath(login.RotationPassword, path.Root("auth_password").AtName("rotation_password_file")) {
			cfg.RotationPasswordFile = login.RotationPassword.ValueString()
			if !login.Password.IsUnknown() && cfg.RotationPasswordFile == login.Password.ValueString() {
				diagnostics.AddAttributeError(path.Root("auth_password").AtName("rotation_password_file"), "Conflicting credential files", "The current and rotation credentials must use separate files.")
			}
		}
	}
	return cfg, diagnostics
}

func (*databaseProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

func (*databaseProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewRoleResource, NewKeyspaceResource, NewGrantResource, NewKeyspaceGrantsResource, NewTableGrantsResource}
}
