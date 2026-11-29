# Terraform provider development

Read `.agents/skills/terraform-provider-dev/SKILL.md` before changing Terraform resources. The Terraform schema and state live in `internal/provider`. Database queries, authorization semantics and client-certificate authentication live in `internal/cql`.

Run `mise run test`, `mise run lint`, and `mise run docs` before submitting changes. Exercise authorization changes on both database engines.
