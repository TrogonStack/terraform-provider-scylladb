# Terraform provider for ScyllaDB and Apache Cassandra

Manage CQL roles and permissions on an existing database. The provider connects directly over mutual TLS and verifies the server against your CA and configured hostname. It supports ScyllaDB certificate authentication and Apache Cassandra's native certificate-to-role authentication.

## Configure a connection

Set `host` to the database endpoint and TLS port, `ca_cert_file` to the server trust bundle and `auth_tls` to the client certificate and private key paths. The certificate identity must map to a database role authorized for the objects you manage. Apache Cassandra uses `system_auth_keyspace = "system_auth"`. ScyllaDB defaults to `system`. See the [provider configuration](docs/index.md).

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

Use `mise install` to install the project tools, then `mise run build` to run the checks and regenerate the documentation. With Docker running, use `mise run test:live` to exercise mutual TLS, imports, drift repair and deletion on disposable instances of both databases.

The provider implementation is licensed under [Apache-2.0](LICENSE). The TrogonStack project template carries its [MIT notice](licenses/template-MIT.txt).
