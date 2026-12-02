---
page_title: "Database provisioning and credential rotation"
subcategory: ""
description: "Provision keyspaces and access declaratively, and rotate credentials without a recurring bootstrap Job."
---

# Database provisioning and credential rotation

The database operator runs the cluster. This provider manages keyspaces, roles and direct permissions after a verified TLS endpoint and an initial management identity are available.

## Establish the initial identity

ScyllaDB 2025.1 supports `auth_superuser_name` and `auth_superuser_salted_password` for initial authentication metadata. Supply these through the supported database configuration path, backed by private secret storage. The configured hash must use an algorithm available on the database host. These settings initialize a fresh database; changing them does not rotate an existing password.

On an existing database, connect using its current management identity and import the existing keyspaces and roles. A dedicated bootstrap shell Job is not required by this provider. Apache Cassandra initialization follows its own supported operator or database authentication procedure.

## Provision the database

```hcl
variable "application_password" {
  type      = string
  sensitive = true
}

resource "scylladb_keyspace" "application" {
  name = "application"
  replication = {
    class       = "NetworkTopologyStrategy"
    datacenters = { dc1 = 3 }
  }
}

resource "scylladb_role" "application" {
  role      = "application_reader"
  can_login = true
  password  = var.application_password
}

resource "scylladb_grant" "read" {
  role_name     = scylladb_role.application.role
  resource_type = "KEYSPACE"
  keyspace      = scylladb_keyspace.application.name
  privilege     = "SELECT"
}
```

Keyspace deletion protection defaults to true, including on import. Set it to false and apply that change before destroying a keyspace. Replication changes do not run database repair; follow the database's repair procedure afterwards. ScyllaDB tablets are optional and cannot be enabled or disabled on an existing keyspace. Cassandra configurations must omit `tablets`.

Inventory direct permissions before adopting an authoritative grants resource. Database-created ownership grants can also be revoked when omitted. Do not assign an individual grant and an authoritative collection ownership of the same direct permission.

## Manage application passwords

Configure `scylladb_role.password` to set and rotate a role password. Omit it to leave the database password unmanaged. Importing a role does not recover its password; the first configured password is applied once. Later changes to that configured value trigger another password update.

The database authenticator must support the `PASSWORD` role option. Pure certificate authenticators can reject it even when the management client is fully authorized. Password authentication over TLS, including password authentication with mutual TLS, supports the tested password lifecycle. The provider returns a value-free rejection when the server does not support the operation.

Cassandra 5.0.9 defaults to a five-second minimum interval between password updates for a role. Respect the server's configured interval when scheduling rotations. Management-password verification tolerates credential-cache propagation by retrying only the same new credential for up to ten seconds, within the caller's deadline.

The database does not expose plaintext passwords. The provider retains the last applied value in sensitive Terraform state and does not detect out-of-band password changes. Sensitive marking masks normal CLI output; it does not encrypt state. Use an encrypted backend with restricted readers and protect backups and state exports.

## Rotate the management identity

Keep the current connection credential separate from the desired role password. Configure `auth_password.rotation_password_file` before changing the password of the identity used by the provider. That file must contain the same desired password as the managed Role. The provider rejects a self-password change without a matching recovery credential and verifies the changed credential through a fresh TLS connection before reporting success.

The connection always attempts `password_file` first. Only a completed TLS verification, negotiation of the supported password authenticator and an explicit bad-credentials response permit one retry with `rotation_password_file`. The username and authentication mode stay the same. A TLS error, network failure, unsupported authenticator or resource-query error never triggers that retry.

After successful rotation, advance the current credential through its declarative secret owner. Retain the rotation credential until that handover is confirmed. If reconciliation stops after the database changes but before the current Secret is updated, the explicit rotation credential allows the next process to recover. The provider never rewrites credential files.

With Crossplane, use separate desired-password and confirmed-connection Secrets. Publish the Role's connection details to the current connection Secret, and point the ProviderConfig's explicit rotation password reference at the desired Secret. Keep the connection Secret across controller restarts. The Crossplane provider's generated resources and installed-package tests cover that integration separately.

The active password identity cannot disable its own login or delete itself. Use another authorized management identity for those operations. Disable any initial default login only after the replacement management identity has been authenticated successfully.
