#!/usr/bin/env bash
# Exercise a built provider against a disposable authenticated database.
set -euo pipefail

engine=${1:?expected cassandra or scylla}
fixture=$(cd "${2:?expected fixture directory}" && pwd)
binary=${3:?expected provider executable}
[[ -x $binary ]]
container=$(cat "$fixture/container")
[[ $(docker inspect --format '{{index .Config.Labels "cql-provider-fixture"}}' "$container") == "$engine" ]]
mode=certificate
if [[ -f $fixture/auth-mode ]]; then mode=$(cat "$fixture/auth-mode"); fi
case $mode in certificate|password|password-mtls) ;; *) echo "Unknown fixture authentication mode" >&2; exit 2 ;; esac
auth=(--ssl --cqlshrc=/tmp/cql-provider-cqlshrc)
case "$engine" in
    cassandra) if [[ $mode == certificate ]]; then auth+=(-u certificate -p ignored); fi; auth_keyspace=system_auth ;;
    scylla) auth_keyspace=system ;;
    *) exit 2 ;;
esac

cql() {
    docker exec "$container" cqlsh "${auth[@]}" localhost 9142 -e "$1"
}

umask 077
work=$(mktemp -d "$fixture/terraform.XXXXXXXX")
export CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1 TF_INPUT=0
export TF_CLI_CONFIG_FILE="$work/terraform.rc" TF_DATA_DIR="$work/.terraform"
assert_no_password_serialization() {
    if [[ $mode == certificate ]]; then return; fi
    python3 - "$fixture/auth/password" "$work" <<'PYTHON'
import sys
from pathlib import Path
credential = Path(sys.argv[1]).read_bytes()
for path in Path(sys.argv[2]).rglob("*"):
    if path.is_file() and (path.suffix in (".tf", ".json", ".log") or ".tfstate" in path.name):
        if credential in path.read_bytes():
            raise SystemExit("Password material appeared in Terraform configuration, state or diagnostic output")
PYTHON
}

tf() {
    local result=0
    terraform -chdir="$work" "$@" > "$work/terraform-output.log" 2>&1 || result=$?
    assert_no_password_serialization || return 1
    cat "$work/terraform-output.log"
    return "$result"
}

cat > "$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  filesystem_mirror {
    path = "$work/mirror"
    include = ["registry.terraform.io/trogonstack/scylladb"]
  }
}
EOF
platform=$(terraform version -json | jq -er .platform)
version=0.0.1
package="$work/mirror/registry.terraform.io/trogonstack/scylladb/$version/$platform"
mkdir -p "$package"
cp "$binary" "$package/terraform-provider-scylladb_v$version"

# Seed only the schema containers. Terraform owns the roles and grants under test.
tag="tfcli_${RANDOM}_$$"
role="${tag}_reader"
other="${tag}_other"
additive="${tag}_single"
collection="${tag}_group"
cleanup() {
    cql "DROP KEYSPACE IF EXISTS $additive; DROP KEYSPACE IF EXISTS $collection; DROP ROLE IF EXISTS $role; DROP ROLE IF EXISTS $other;" >/dev/null || true
}
trap cleanup EXIT
for ((i=0; i<90; i++)); do
    if cql 'SELECT release_version FROM system.local;' >/dev/null 2>&1; then break; fi
    sleep 2
done
cql "CREATE KEYSPACE $additive WITH replication = {'class':'SimpleStrategy','replication_factor':1};
     CREATE KEYSPACE $collection WITH replication = {'class':'SimpleStrategy','replication_factor':1};
     CREATE TABLE $additive.records (id int PRIMARY KEY);
     CREATE TABLE $collection.records (id int PRIMARY KEY);
     CREATE ROLE $other;"

published=$(docker port "$container" 9142/tcp)
export TF_VAR_host="localhost:${published##*:}" TF_VAR_tls="$fixture/tls" TF_VAR_auth="$auth_keyspace"
export TF_VAR_provider_auth_mode=certificate TF_VAR_client_certificate=true TF_VAR_credentials_dir="$fixture/auth"
if [[ $mode != certificate ]]; then TF_VAR_provider_auth_mode=password; fi
if [[ $mode == password ]]; then TF_VAR_client_certificate=false; fi
export TF_VAR_role="$role" TF_VAR_single="$additive" TF_VAR_collection="$collection"
export TF_VAR_login=false TF_VAR_additive_enabled=true TF_VAR_bindings=true

cat > "$work/main.tf" <<'HCL'
terraform {
  required_providers {
    scylladb = {
      source = "trogonstack/scylladb"
      version = "= 0.0.1"
    }
  }
}
variable "provider_auth_mode" { type = string }
variable "client_certificate" { type = bool }
variable "credentials_dir" { type = string }
variable "host" { type = string }
variable "tls" { type = string }
variable "auth" { type = string }
variable "role" { type = string }
variable "single" { type = string }
variable "collection" { type = string }
variable "login" { type = bool }
variable "additive_enabled" { type = bool }
variable "bindings" { type = bool }

provider "scylladb" {
  host = var.host
  system_auth_keyspace = var.auth
  ca_cert_file = "${var.tls}/ca.crt"
  auth_mode = var.provider_auth_mode
  auth_password = var.provider_auth_mode == "password" ? {
    username_file = "${var.credentials_dir}/username"
    password_file = "${var.credentials_dir}/password"
  } : null
  auth_tls = var.client_certificate ? {
    cert_file = "${var.tls}/client.crt"
    key_file = "${var.tls}/client.key"
  } : null
}
resource "scylladb_role" "reader" {
  role = var.role
  can_login = var.login
}
resource "scylladb_grant" "single" {
  count = var.additive_enabled ? 1 : 0
  role_name = scylladb_role.reader.role
  privilege = "SELECT"
  resource_type = "TABLE"
  keyspace = var.single
  identifier = "records"
}
resource "scylladb_keyspace_grants" "managed" {
  keyspace = var.collection
  dynamic "grant" {
    for_each = var.bindings ? [1] : []
    content {
      role = scylladb_role.reader.role
      privileges = ["SELECT"]
    }
  }
}
resource "scylladb_table_grants" "managed" {
  keyspace = var.collection
  table = "records"
  dynamic "grant" {
    for_each = var.bindings ? [1] : []
    content {
      role = scylladb_role.reader.role
      privileges = ["MODIFY"]
    }
  }
}
HCL

plan_exit() {
    local expected=$1 result=0
    tf plan -no-color -detailed-exitcode > "$work/plan.log" || result=$?
    if [[ $result != "$expected" ]]; then cat "$work/plan.log" >&2; return 1; fi
}
apply() { tf apply -auto-approve -no-color; }

# Use the CQL client directly so provider state cannot satisfy these assertions.
json_rows() {
    cql "$1" | sed -n '/^[[:space:]]*{/p' | jq -sc .
}
assert_grants() {
    local actual
    actual=$(json_rows "SELECT JSON permissions FROM $auth_keyspace.role_permissions WHERE role='$1' AND resource='$2';" | jq -c '([.[].permissions[]?] | sort)')
    if [[ $actual != "$3" ]]; then echo "Unexpected direct grants on $2 for $1: $actual (expected $3)" >&2; return 1; fi
}
assert_role() {
    local actual
    actual=$(json_rows "SELECT JSON can_login, is_superuser FROM $auth_keyspace.roles WHERE role='$role';" | jq -c 'map([.can_login,.is_superuser])')
    if [[ $actual != "$1" ]]; then echo "Unexpected role flags: $actual (expected $1)" >&2; return 1; fi
}

tf init -no-color
apply
assert_role '[[false,false]]'
assert_grants "$role" "data/$additive/records" '["SELECT"]'
assert_grants "$role" "data/$collection" '["SELECT"]'
assert_grants "$role" "data/$collection/records" '["MODIFY"]'
plan_exit 0

# Remove local bindings, then reconstruct the same state using the public import IDs.
tf state rm scylladb_role.reader 'scylladb_grant.single[0]' scylladb_keyspace_grants.managed scylladb_table_grants.managed
tf import scylladb_role.reader "$role"
tf import 'scylladb_grant.single[0]' "$role|SELECT|TABLE|$additive|records"
tf import scylladb_keyspace_grants.managed "$collection"
tf import scylladb_table_grants.managed "$collection.records"
plan_exit 0

cql "GRANT MODIFY ON TABLE $additive.records TO $role;
     REVOKE SELECT ON TABLE $additive.records FROM $role;
     GRANT ALTER ON KEYSPACE $collection TO $other;
     GRANT SELECT ON TABLE $collection.records TO $other;
     REVOKE MODIFY ON TABLE $collection.records FROM $role;"
plan_exit 2
export TF_VAR_login=true
apply
assert_role '[[true,false]]'
assert_grants "$role" "data/$additive/records" '["MODIFY","SELECT"]'
assert_grants "$other" "data/$collection" '[]'
assert_grants "$other" "data/$collection/records" '[]'
assert_grants "$role" "data/$collection/records" '["MODIFY"]'
plan_exit 0

export TF_VAR_additive_enabled=false TF_VAR_bindings=false
apply
assert_grants "$role" "data/$additive/records" '["MODIFY"]'
assert_grants "$role" "data/$collection" '[]'
assert_grants "$role" "data/$collection/records" '[]'
plan_exit 0

# An out-of-band role must lose its direct permissions during collection deletion too.
export TF_VAR_bindings=true
apply
cql "GRANT SELECT ON KEYSPACE $collection TO $other; GRANT MODIFY ON TABLE $collection.records TO $other;"
tf destroy -auto-approve -no-color
assert_role '[]'
assert_grants "$other" "data/$collection" '[]'
assert_grants "$other" "data/$collection/records" '[]'
[[ -z $(tf state list) ]]
echo "Terraform CLI lifecycle passed against $engine."
