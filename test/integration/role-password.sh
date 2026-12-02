#!/usr/bin/env bash
set -Eeuo pipefail
stage=setup
trap 'printf "Role-password verification failed during %s at line %s\n" "$stage" "$LINENO" >&2' ERR

engine=${1:?expected cassandra or scylla}
fixture=$(cd "${2:?expected fixture directory}" && pwd)
binary=${3:?expected provider executable}
[[ -x $binary ]]
container=$(cat "$fixture/container")
[[ $(docker inspect --format '{{index .Config.Labels "cql-provider-fixture"}}' "$container") == "$engine" ]]
mode=$(cat "$fixture/auth-mode")
case $mode in certificate|password|password-mtls) ;; *) exit 2 ;; esac
case $engine in cassandra) auth_keyspace=system_auth ;; scylla) auth_keyspace=system ;; *) exit 2 ;; esac
owner=$(docker exec "$container" id -u)
umask 077
work=$(mktemp -d "$fixture/role-password.XXXXXXXX")
remote="/tmp/${work##*/}"
role="tfpassword_${RANDOM}_$$"
administrator="${role}_admin"
remote_files=()
export CHECKPOINT_DISABLE=1 TF_IN_AUTOMATION=1 TF_INPUT=0
export TF_CLI_CONFIG_FILE="$work/terraform.rc" TF_DATA_DIR="$work/.terraform"

copy_private_file() {
    python3 - "$1" "$2" "$owner" <<'PYTHON' | docker cp -a - "$container:/"
import sys, tarfile
from pathlib import Path
source = Path(sys.argv[1])
with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as archive:
    entry = archive.gettarinfo(str(source), arcname=sys.argv[2].lstrip('/'))
    entry.uid = entry.gid = int(sys.argv[3])
    entry.uname = entry.gname = ''
    entry.mode = 0o600
    with source.open('rb') as content:
        archive.addfile(entry, content)
PYTHON
    remote_files+=("$2")
}

python3 - "$fixture" "$work" "$remote" "$mode" <<'PYTHON'
import configparser, secrets, sys
from pathlib import Path
fixture, work = map(Path, sys.argv[1:3])
remote, mode = sys.argv[3:]
for version in ('initial', 'rotated', 'external'):
    path = work / (version + '.password')
    path.write_text(secrets.token_hex(16) + "'" + secrets.token_hex(4))
    path.chmod(0o600)
config = configparser.ConfigParser(interpolation=None)
config.read(fixture / 'cqlshrc')
if mode == 'certificate':
    credentials = work / 'admin.credentials'
    value = secrets.token_hex(16)
    credentials.write_text(''.join(f'[{section}]\nusername=certificate\npassword={value}\n\n' for section in ('PlainTextAuthProvider', 'plain_text_auth')))
    credentials.chmod(0o600)
    config['authentication'] = {'credentials': remote + '-admin-credentials'}
with (work / 'admin.cqlshrc').open('w') as output:
    config.write(output)
PYTHON
copy_private_file "$work/admin.cqlshrc" "$remote-admin-cqlshrc"
if [[ $mode == certificate ]]; then copy_private_file "$work/admin.credentials" "$remote-admin-credentials"; fi

admin_cql() {
    docker exec "$container" cqlsh --ssl --cqlshrc="$remote-admin-cqlshrc" localhost 9142 -e "$1"
}
cleanup() {
    local result=$?
    trap - EXIT
    set +e
    admin_cql "DROP ROLE IF EXISTS $role; DROP ROLE IF EXISTS $administrator;" >/dev/null 2>&1
    docker exec "$container" rm -f "${remote_files[@]}" >/dev/null 2>&1
    if [[ $result == 0 ]]; then
        rm -rf "$work"
    else
        echo 'Protected role-password failure artifacts retained in fixture' >&2
    fi
    exit "$result"
}
trap cleanup EXIT

assert_outputs_safe() {
    python3 - "$work" "$fixture/auth/password" <<'PYTHON'
import base64, json, sys
from pathlib import Path
work, login_file = map(Path, sys.argv[1:])
values = [p.read_bytes() for p in work.glob('*.password')]
if login_file.exists():
    login = login_file.read_bytes()
    values.append(login)
    for path in work.rglob('*'):
        if path.is_file() and (path.suffix in ('.tf', '.json', '.log') or '.tfstate' in path.name):
            if login in path.read_bytes():
                raise SystemExit('Provider login credential entered Terraform serialization')
for path in work.glob('*.log'):
    body = path.read_bytes()
    for value in values:
        encodings = [value, base64.b64encode(value), json.dumps(value.decode()).encode(), value.replace(b"'", b"''")]
        if any(encoded in body for encoded in encodings):
            raise SystemExit('Role credential entered diagnostic output')
PYTHON
}

tf() {
    local result=0
    terraform -chdir="$work" "$@" > "$work/terraform-output.log" 2>&1 || result=$?
    assert_outputs_safe || exit 1
    return "$result"
}
plan_exit() {
    local expected=$1 result=0
    tf plan -no-color -detailed-exitcode || result=$?
    if [[ $result != "$expected" ]]; then
        echo 'Unexpected Terraform role-password plan result; protected diagnostics retained in fixture' >&2
        return 1
    fi
}
password_update_window() {
    # Cassandra 5 enforces a five-second minimum between password writes for each role.
    if [[ $engine == cassandra ]]; then sleep 6; fi
}
apply() {
    tf apply -auto-approve -no-color
    if [[ ${1:-true} == true ]]; then password_update_window; fi
}

cat > "$TF_CLI_CONFIG_FILE" <<EOF_CONFIG
provider_installation {
  filesystem_mirror {
    path = "$work/mirror"
    include = ["registry.terraform.io/trogonstack/scylladb"]
  }
}
EOF_CONFIG
platform=$(terraform version -json | jq -er .platform)
package="$work/mirror/registry.terraform.io/trogonstack/scylladb/0.0.1/$platform"
mkdir -p "$package"
cp "$binary" "$package/terraform-provider-scylladb_v0.0.1"
TF_VAR_host="localhost:$(cat "$fixture/port")"
export TF_VAR_host TF_VAR_tls="$fixture/tls" TF_VAR_auth="$auth_keyspace"
export TF_VAR_role="$role" TF_VAR_credentials_dir="$fixture/auth" TF_VAR_provider_auth_mode=certificate TF_VAR_client_certificate=true
if [[ $mode != certificate ]]; then TF_VAR_provider_auth_mode=password; fi
if [[ $mode == password ]]; then TF_VAR_client_certificate=false; fi
export TF_VAR_password_file="$work/initial.password" TF_VAR_manage_password=true
cat > "$work/main.tf" <<'HCL'
terraform {
  required_providers {
    scylladb = { source = "trogonstack/scylladb", version = "= 0.0.1" }
  }
}
variable "host" { type = string }
variable "tls" { type = string }
variable "auth" { type = string }
variable "role" { type = string }
variable "credentials_dir" { type = string }
variable "provider_auth_mode" { type = string }
variable "client_certificate" { type = bool }
variable "password_file" { type = string }
variable "manage_password" { type = bool }
variable "rotation_password_file" {
  type = string
  default = null
}
variable "superuser" {
  type = bool
  default = false
}
variable "login" {
  type = bool
  default = true
}
provider "scylladb" {
  host = var.host
  system_auth_keyspace = var.auth
  ca_cert_file = "${var.tls}/ca.crt"
  auth_mode = var.provider_auth_mode
  auth_password = var.provider_auth_mode == "password" ? {
    username_file = "${var.credentials_dir}/username"
    password_file = "${var.credentials_dir}/password"
    rotation_password_file = var.rotation_password_file
  } : null
  auth_tls = var.client_certificate ? {
    cert_file = "${var.tls}/client.crt"
    key_file = "${var.tls}/client.key"
  } : null
}
resource "scylladb_role" "managed" {
  role = var.role
  can_login = var.login
  is_superuser = var.superuser
  password = var.manage_password ? file(var.password_file) : null
}
HCL

assert_state() {
    terraform -chdir="$work" state pull > "$work/state.json"
    python3 - "$work/state.json" "$1" <<'PYTHON'
import base64, json, sys
from pathlib import Path
state = json.loads(Path(sys.argv[1]).read_text())
instance = next(resource['instances'][0] for resource in state['resources'] if resource['type'] == 'scylladb_role')
private = base64.b64decode(instance.get('private') or '')
tracking = json.loads(private) if private else {}
marker = tracking.get('role_password_applied_v1')
if sys.argv[2] == 'unmanaged':
    if instance['attributes'].get('password') is not None or marker is not None:
        raise SystemExit('Unmanaged role password retained value or application marker')
else:
    expected = Path(sys.argv[2]).read_text()
    if instance['attributes'].get('password') != expected or marker is None or base64.b64decode(marker) != b'true':
        raise SystemExit('Managed role password or application marker was not persisted')
    if expected.encode() in private:
        raise SystemExit('Role credential entered private-state metadata')
PYTHON
    assert_outputs_safe
}

check_login() {
    local password_file=$1 expected=$2 login_role=${3:-$role} result=1
    if [[ $mode == certificate ]]; then return; fi
    python3 - "$fixture/cqlshrc" "$work" "$remote" "$login_role" "$password_file" <<'PYTHON'
import configparser, sys
from pathlib import Path
source, work = map(Path, sys.argv[1:3])
remote, role, password_file = sys.argv[3:]
config = configparser.ConfigParser(interpolation=None)
config.read(source)
config['authentication'] = {'credentials': remote + '-role-credentials'}
with (work / 'role.cqlshrc').open('w') as output:
    config.write(output)
password = Path(password_file).read_text()
credentials = work / 'role.credentials'
credentials.write_text(''.join(f'[{section}]\nusername={role}\npassword={password}\n\n' for section in ('PlainTextAuthProvider', 'plain_text_auth')))
credentials.chmod(0o600)
PYTHON
    copy_private_file "$work/role.cqlshrc" "$remote-role-cqlshrc"
    copy_private_file "$work/role.credentials" "$remote-role-credentials"
    for ((i=0; i<12; i++)); do
        result=0
        docker exec "$container" cqlsh --ssl --cqlshrc="$remote-role-cqlshrc" localhost 9142 -e 'SELECT release_version FROM system.local;' >/dev/null 2>&1 || result=$?
        if [[ $expected == success && $result == 0 ]] || [[ $expected == failure && $result != 0 ]]; then return; fi
        sleep 1
    done
    echo 'Role password did not produce the expected database login result' >&2
    return 1
}

prepare_private_statement() {
    python3 - "${3:-$role}" "$1" "$2" "$work/statement.cql" <<'PYTHON'
import sys
from pathlib import Path
role, operation, password_file, destination = sys.argv[1:]
password = Path(password_file).read_text().replace("'", "''")
if operation in ('create', 'create-admin'):
    superuser = 'true' if operation == 'create-admin' else 'false'
    statement = f'CREATE ROLE "{role}" WITH LOGIN = true AND SUPERUSER = {superuser} AND PASSWORD = \'{password}\';'
else:
    statement = f'ALTER ROLE "{role}" WITH PASSWORD = \'{password}\';'
Path(destination).write_text(statement)
PYTHON
    copy_private_file "$work/statement.cql" "$remote-statement.cql"
}
private_statement() {
    prepare_private_statement "$@"
    docker exec "$container" cqlsh --ssl --cqlshrc="$remote-admin-cqlshrc" localhost 9142 -f "$remote-statement.cql" >/dev/null 2>&1
    password_update_window
}

stage=initialization
tf init -no-color
if [[ $mode == certificate ]]; then
    stage=certificate-capability
    prepare_private_statement create "$work/initial.password"
    python3 - "$container" "$remote" <<'PYTHON_CAPABILITY'
import re, subprocess, sys
container, remote = sys.argv[1:]
result = subprocess.run(['docker', 'exec', container, 'cqlsh', '--ssl', '--cqlshrc=' + remote + '-admin-cqlshrc', 'localhost', '9142', '-f', remote + '-statement.cql'], capture_output=True, text=True, timeout=30)
unsupported = re.search(r"(?is)(?:password.{0,100}(?:not supported|not support|unsupported|doesn't support))|(?:(?:not supported|not support|unsupported|doesn't support).{0,100}password)", result.stdout + result.stderr)
if result.returncode == 0 or not unsupported:
    raise SystemExit('Certificate-only fixture did not reject the unsupported password capability as expected')
PYTHON_CAPABILITY
    result=0
    tf apply -auto-approve -no-color || result=$?
    if [[ $result == 0 ]]; then
        echo 'Terraform unexpectedly accepted a password on a certificate-only authenticator' >&2
        exit 1
    fi
    python3 - "$work/terraform-output.log" <<'PYTHON_DIAGNOSTIC'
from pathlib import Path
import sys
body = Path(sys.argv[1]).read_text()
if 'database rejected the request' not in body or '0x2200' not in body:
    raise SystemExit('Terraform did not preserve the safe unsupported-password request category')
PYTHON_DIAGNOSTIC
    if [[ $(admin_cql "SELECT JSON role FROM $auth_keyspace.roles WHERE role='$role';" | sed -n '/^[[:space:]]*{/p' | jq -sc length) != 0 ]]; then
        echo 'Rejected password creation left a database role behind' >&2
        exit 1
    fi
    echo "Terraform safely rejected unsupported role passwords against $engine/$mode."
    exit 0
fi
stage=create
apply
assert_state "$work/initial.password"
check_login "$work/initial.password" success
plan_exit 0
stage=rotation
export TF_VAR_password_file="$work/rotated.password"
apply
assert_state "$work/rotated.password"
check_login "$work/rotated.password" success
check_login "$work/initial.password" failure
plan_exit 0
stage=unmanage
export TF_VAR_manage_password=false
apply false
assert_state unmanaged
check_login "$work/rotated.password" success
stage=unmanaged-external-change
private_statement alter "$work/external.password"
check_login "$work/external.password" success
plan_exit 0
tf destroy -auto-approve -no-color

stage=adoption
private_statement create "$work/initial.password"
export TF_VAR_manage_password=true TF_VAR_password_file="$work/rotated.password"
tf import scylladb_role.managed "$role"
assert_state unmanaged
terraform -chdir="$work" state pull > "$work/synthesized.json"
python3 - "$work/synthesized.json" "$work/rotated.password" <<'PYTHON'
import json, sys
from pathlib import Path
path, password_file = map(Path, sys.argv[1:])
state = json.loads(path.read_text())
instance = next(resource['instances'][0] for resource in state['resources'] if resource['type'] == 'scylladb_role')
instance['attributes']['password'] = password_file.read_text()
instance.pop('private', None)
state['serial'] += 1
path.write_text(json.dumps(state))
PYTHON
tf state push "$work/synthesized.json"
plan_exit 2
apply
assert_state "$work/rotated.password"
check_login "$work/rotated.password" success
check_login "$work/initial.password" failure
plan_exit 0
plan_exit 0
tf destroy -auto-approve -no-color
if [[ $(admin_cql "SELECT JSON role FROM $auth_keyspace.roles WHERE role='$role';" | sed -n '/^[[:space:]]*{/p' | jq -sc length) != 0 ]]; then
    echo 'Role remained in the database after Terraform deletion' >&2
    exit 1
fi

if [[ $mode != certificate ]]; then
    stage=management-handover
    private_statement create-admin "$work/initial.password" "$administrator"
    mkdir "$work/self-auth"
    printf '%s' "$administrator" > "$work/self-auth/username"
    cp "$work/initial.password" "$work/self-auth/password"
    export TF_VAR_role="$administrator" TF_VAR_credentials_dir="$work/self-auth" TF_VAR_superuser=true
    export TF_VAR_rotation_password_file="$work/rotated.password"
    tf import scylladb_role.managed "$administrator"
    apply
    assert_state "$work/rotated.password"
    check_login "$work/rotated.password" success "$administrator"
    check_login "$work/initial.password" failure "$administrator"
    cmp -s "$work/self-auth/password" "$work/initial.password"
    plan_exit 0

    stage=management-candidate-protection
    export TF_VAR_password_file="$work/external.password"
    result=0
    tf apply -auto-approve -no-color || result=$?
    if [[ $result == 0 ]]; then
        echo 'Administrator rotation accepted an unrelated recovery credential' >&2
        exit 1
    fi
    check_login "$work/rotated.password" success "$administrator"
    check_login "$work/external.password" failure "$administrator"

    stage=management-login-protection
    export TF_VAR_password_file="$work/rotated.password" TF_VAR_login=false
    result=0
    tf apply -auto-approve -no-color || result=$?
    if [[ $result == 0 ]]; then
        echo 'Provider disabled its own current password identity' >&2
        exit 1
    fi
    check_login "$work/rotated.password" success "$administrator"
    stage=management-deletion-protection
    export TF_VAR_login=true
    result=0
    tf destroy -auto-approve -no-color || result=$?
    if [[ $result == 0 ]]; then
        echo 'Provider deleted its own current password identity' >&2
        exit 1
    fi
    check_login "$work/rotated.password" success "$administrator"

    stage=management-cleanup
    export TF_VAR_credentials_dir="$fixture/auth"
    unset TF_VAR_rotation_password_file
    tf destroy -auto-approve -no-color
fi

echo "Terraform role-password lifecycle passed against $engine/$mode."
