# Terraform provider for ScyllaDB and Apache Cassandra

Manage CQL roles and permissions on an existing database. The provider connects directly over TLS and verifies the server against your CA and configured hostname. Choose certificate authentication or username/password authentication. Plaintext connections and disabled server verification are not supported.

## Configure a connection

Set `host` to the database endpoint and TLS port, and `ca_cert_file` to the server trust bundle. Apache Cassandra uses `system_auth_keyspace = "system_auth"`; ScyllaDB defaults to `system`.

Certificate authentication is the default. Configure `auth_tls` with client certificate and private key paths; the certificate identity must map to an authorized database role.

For password authentication, set `auth_mode = "password"` and configure `auth_password.username_file` and `auth_password.password_file`. The files contain the username and password respectively; their contents are used unchanged, including whitespace. Keep these files private and avoid adding a trailing newline unintentionally. Credentials must be nonempty UTF-8 without NUL, with each file no larger than 64 KiB. If the server also requires a TLS client certificate, configure `auth_tls` as well.

The authentication mode is explicit: password mode requires a completed CQL password exchange and cannot silently use a certificate identity instead. Connection credentials do not become resource attributes or password-management functionality. Role reconciliation preserves externally managed passwords. Password-mode request diagnostics retain the operation and CQL error code when available, and omit server error text. Consult protected database logs for detailed causes.

See the [provider configuration](docs/index.md) and [password connection example](examples/provider-password/provider.tf).

## Choose a resource

| Resource | Ownership |
| --- | --- |
| [scylladb_role](docs/resources/role.md) | A role's login and superuser flags. |
| [scylladb_grant](docs/resources/grant.md) | One direct privilege for one role. Other privileges on the same object are preserved. |
| [scylladb_keyspace_grants](docs/resources/keyspace_grants.md) | The full set of direct permissions on an existing keyspace. |
| [scylladb_table_grants](docs/resources/table_grants.md) | The full set of direct permissions on an existing table. |

Authoritative resources revoke direct permissions omitted from the configuration. On deletion they revoke the grants on their target. Give each direct permission a single owner.

The live tests cover ScyllaDB 2026.1.15 and Apache Cassandra 5.0.9. For `ALL PERMISSIONS`, the provider uses the native permission set verified for each supported release. Specify individual privileges on other releases.

## Build

Use `mise install` to install the project tools, then `mise run build` to run the checks and regenerate the documentation. With Docker running, use `mise run test:live` to exercise certificate authentication, password authentication over TLS, password authentication with mutual TLS, imports, drift repair and deletion on disposable instances of both databases. Set `CQL_AUTH_MODE` to `certificate`, `password`, or `password-mtls` to run one authentication mode.
