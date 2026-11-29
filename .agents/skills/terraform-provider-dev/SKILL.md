---
name: terraform-provider-dev
description: Implement and test Terraform resources for ScyllaDB and Apache Cassandra.
---

# Terraform provider development

Keep CQL queries, connection settings and permission semantics in `internal/cql`. Terraform schemas, imports and state reconciliation live in `internal/provider`. Update the examples when a schema changes and regenerate the registry documentation with `mise run docs`.

An individual grant owns one privilege. An authoritative collection owns all direct privileges on its target. Test ownership boundaries by granting an unrelated privilege with CQL and checking it directly after Terraform reconciles. Exercise create, import, drift repair and deletion on both engines with `mise run test:live`.
