#!/usr/bin/env bash
set -euo pipefail

engine=${1:?expected cassandra or scylla}
fixture=$(cd "${2:?expected fixture directory}" && pwd)
binary=${3:?expected provider executable}
[[ -x $binary ]]
container=$(cat "$fixture/container")
[[ $(docker inspect --format '{{index .Config.Labels "cql-provider-fixture"}}' "$container") == "$engine" ]]
mode=$(cat "$fixture/auth-mode")
case $mode in certificate|password|password-mtls) ;; *) exit 2 ;; esac
auth=(--ssl --cqlshrc=/tmp/cql-provider-cqlshrc)
case $engine in
    cassandra) auth_keyspace=system_auth; if [[ $mode == certificate ]]; then auth+=(-u certificate -p ignored); fi ;;
    scylla) auth_keyspace=system ;;
    *) exit 2 ;;
esac
cql() { docker exec "$container" cqlsh "${auth[@]}" localhost 9142 -e "$1"; }
json_rows() { cql "$1" | sed -n '/^[[:space:]]*{/p' | jq -sc .; }

umask 077
work=$(mktemp -d "$fixture/keyspace.XXXXXXXX")
export CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1 TF_INPUT=0
export TF_CLI_CONFIG_FILE="$work/terraform.rc" TF_DATA_DIR="$work/.terraform"
cat > "$TF_CLI_CONFIG_FILE" <<EOF
provider_installation {
  filesystem_mirror {
    path = "$work/mirror"
    include = ["registry.terraform.io/trogonstack/scylladb"]
  }
}
EOF
platform=$(terraform version -json | jq -er .platform)
package="$work/mirror/registry.terraform.io/trogonstack/scylladb/0.0.1/$platform"
mkdir -p "$package"
cp "$binary" "$package/terraform-provider-scylladb_v0.0.1"

tf() {
    local result=0
    terraform -chdir="$work" "$@" > "$work/output.log" 2>&1 || result=$?
    if [[ $mode != certificate ]]; then
        if ! python3 - "$fixture/auth/password" "$work" <<'PYTHON'
import sys
from pathlib import Path
credential = Path(sys.argv[1]).read_bytes()
for path in Path(sys.argv[2]).rglob("*"):
    if path.is_file() and (path.suffix in (".tf", ".json", ".log") or ".tfstate" in path.name):
        if credential in path.read_bytes():
            raise SystemExit("Management credential appeared in Terraform configuration, state or diagnostic output")
PYTHON
        then
            return 1
        fi
    fi
    cat "$work/output.log"
    return "$result"
}
plan_exit() {
    local result=0 expected=$1
    tf plan -no-color -detailed-exitcode > "$work/plan.log" || result=$?
    if [[ $result != "$expected" ]]; then cat "$work/plan.log" >&2; return 1; fi
}

name="tfkeyspace_${RANDOM}_$$"
simple="${name}_simple"
cleanup() { cql "DROP KEYSPACE IF EXISTS $name; DROP KEYSPACE IF EXISTS $simple;" >/dev/null 2>&1 || true; }
trap cleanup EXIT
published=$(docker port "$container" 9142/tcp)
export TF_VAR_host="localhost:${published##*:}" TF_VAR_tls="$fixture/tls" TF_VAR_auth="$auth_keyspace"
export TF_VAR_provider_auth_mode=certificate TF_VAR_client_certificate=true TF_VAR_credentials_dir="$fixture/auth"
if [[ $mode != certificate ]]; then TF_VAR_provider_auth_mode=password; fi
if [[ $mode == password ]]; then TF_VAR_client_certificate=false; fi
export TF_VAR_name="$name" TF_VAR_simple="$simple" TF_VAR_durable=true
export TF_VAR_datacenter
TF_VAR_datacenter=$(json_rows 'SELECT JSON data_center FROM system.local;' | jq -er '.[0].data_center')
export TF_VAR_primary_tablets=null TF_VAR_simple_tablets=null
if [[ $engine == scylla ]]; then
    TF_VAR_primary_tablets='{"enabled":false}'
    TF_VAR_simple_tablets='{"enabled":false}'
fi
unset TF_VAR_protection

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
variable "name" { type = string }
variable "simple" { type = string }
variable "datacenter" { type = string }
variable "durable" { type = bool }
variable "primary_tablets" { type = object({ enabled = bool }) }
variable "simple_tablets" { type = object({ enabled = bool }) }
variable "protection" {
  type = bool
  default = null
}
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
resource "scylladb_keyspace" "managed" {
  name = var.name
  replication = {
    class = "NetworkTopologyStrategy"
    datacenters = { (var.datacenter) = 1 }
  }
  durable_writes = var.durable
  deletion_protection = var.protection
  tablets = var.primary_tablets
}
resource "scylladb_keyspace" "simple" {
  name = var.simple
  replication = {
    class = "SimpleStrategy"
    replication_factor = 1
  }
  deletion_protection = var.protection
  tablets = var.simple_tablets
}
HCL

assert_keyspace() {
    local actual
    actual=$(json_rows "SELECT JSON durable_writes, replication FROM system_schema.keyspaces WHERE keyspace_name='$name';")
    jq -e --argjson durable "$1" --arg dc "$TF_VAR_datacenter" 'length == 1 and .[0].durable_writes == $durable and .[0].replication[$dc] == "1"' <<< "$actual" >/dev/null
}
tf init -no-color
tf apply -auto-approve -no-color
assert_keyspace true
plan_exit 0
tf show -json > "$work/state.json"
jq -e '[.values.root_module.resources[].values.deletion_protection] | all(. == true)' "$work/state.json" >/dev/null
if tf destroy -auto-approve -no-color > "$work/protected-destroy.log"; then
    echo 'Default deletion protection allowed keyspace deletion' >&2
    exit 1
fi
grep -F 'Keyspace deletion is protected' "$work/protected-destroy.log" >/dev/null
assert_keyspace true

tf state rm scylladb_keyspace.managed scylladb_keyspace.simple
tf import scylladb_keyspace.managed "$name"
tf import scylladb_keyspace.simple "$simple"
plan_exit 0
assert_keyspace true

cql "ALTER KEYSPACE $name WITH durable_writes = false;" >/dev/null
plan_exit 2
tf apply -auto-approve -no-color
assert_keyspace true
export TF_VAR_durable=false
tf apply -auto-approve -no-color
assert_keyspace false
plan_exit 0

if [[ $engine == scylla ]]; then
    export TF_VAR_primary_tablets='{"enabled":true}'
    plan_exit 1
    grep -F 'tablet enablement cannot be changed' "$work/plan.log" >/dev/null
    assert_keyspace false
    export TF_VAR_primary_tablets='{"enabled":false}'
fi

export TF_VAR_protection=false
tf apply -auto-approve -no-color
export TF_VAR_name="${name}_replacement"
tf plan -no-color -out="$work/replacement.tfplan"
tf show -json "$work/replacement.tfplan" > "$work/replacement.json"
jq -e '.resource_changes[] | select(.address == "scylladb_keyspace.managed") | .change.actions == ["delete", "create"] and any(.change.replace_paths[]; . == ["name"])' "$work/replacement.json" >/dev/null
if [[ $engine == scylla ]]; then
    export TF_VAR_primary_tablets='{"enabled":true}'
    tf plan -no-color -out="$work/replacement.tfplan"
    tf show -json "$work/replacement.tfplan" > "$work/replacement.json"
    jq -e '.resource_changes[] | select(.address == "scylladb_keyspace.managed") | .change.actions == ["delete", "create"] and .change.after.tablets.enabled == true' "$work/replacement.json" >/dev/null
    export TF_VAR_primary_tablets='{"enabled":false}'
fi
export TF_VAR_name="$name"
plan_exit 0
tf destroy -auto-approve -no-color
remaining=$(json_rows "SELECT JSON keyspace_name FROM system_schema.keyspaces WHERE keyspace_name='$name';")
[[ $remaining == '[]' ]]
remaining=$(json_rows "SELECT JSON keyspace_name FROM system_schema.keyspaces WHERE keyspace_name='$simple';")
[[ $remaining == '[]' ]]
echo "Terraform keyspace lifecycle, import, drift, replacement planning and deletion guards passed for $engine/$mode."
