#!/usr/bin/env bash
# Start or remove an isolated, TLS-authenticated CQL database.
set -euo pipefail

action=${1:?expected start, stop or rotate-password}
engine=${2:?expected cassandra or scylla}
dir=${3:?expected a private fixture directory}
case $engine in
    cassandra) image=cassandra:5.0.9 ;;
    scylla) image=scylladb/scylla:2026.1.15 ;;
    *) exit 2 ;;
esac

copy_private_file() {
    python3 - "$1" "$2" "$owner" <<'PYTHON' | docker cp -a - "$id:/"
import sys,tarfile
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
}

copy_cqlshrc() {
    local mode=$1 destination=$2 password_file=${3:-$dir/auth/password} username_file=${4:-$dir/auth/username}
    local remote_prefix=${5:-/tmp/cql-provider}
    python3 - "$mode" "$destination" "$username_file" "$password_file" "$remote_prefix" <<'PYTHON' || return 1
import sys
from pathlib import Path
mode, destination, username_file, password_file, remote_prefix = sys.argv[1:]
text = '[ssl]\nvalidate=true\ncertfile=/cql-test-tls/ca.crt\n'
if mode != 'password':
    text += 'usercert=/cql-test-tls/client.crt\nuserkey=/cql-test-tls/client.key\n'
if mode != 'certificate':
    username = Path(username_file).read_text()
    password = Path(password_file).read_text()
    credentials = Path(destination + '.credentials')
    credentials.write_text(''.join(f'[{section}]\nusername={username}\npassword={password}\n\n' for section in ['PlainTextAuthProvider', 'plain_text_auth']))
    credentials.chmod(0o600)
    text += f'\n[authentication]\ncredentials={remote_prefix}-credentials\n'
path = Path(destination)
path.write_text(text)
path.chmod(0o600)
PYTHON
    if [[ $(docker inspect --format '{{.State.Running}}' "$id") == true ]]; then
        if [[ $mode != certificate ]]; then
            copy_private_file "$destination.credentials" "$remote_prefix-credentials.new" || return 1
            docker exec "$id" mv "$remote_prefix-credentials.new" "$remote_prefix-credentials" || return 1
        fi
        copy_private_file "$destination" "$remote_prefix-cqlshrc.new" || return 1
        docker exec "$id" mv "$remote_prefix-cqlshrc.new" "$remote_prefix-cqlshrc" || return 1
    else
        if [[ $mode != certificate ]]; then copy_private_file "$destination.credentials" "$remote_prefix-credentials" || return 1; fi
        copy_private_file "$destination" "$remote_prefix-cqlshrc" || return 1
    fi
}

probe_password() {
    local password_file=$1 i result=1
    if ! copy_cqlshrc "$mode" "$dir/cqlshrc.pending" "$password_file" "$dir/auth/username" /tmp/cql-provider-pending >/dev/null 2>&1; then
        rm -f "$dir/cqlshrc.pending" "$dir/cqlshrc.pending.credentials"
        return 2
    fi
    # Allow the database's credential cache to expire before testing the old login.
    for ((i=0; i<3; i++)); do
        if docker exec "$id" cqlsh --ssl --cqlshrc=/tmp/cql-provider-pending-cqlshrc localhost 9142 -e 'SELECT release_version FROM system.local;' >/dev/null 2>&1; then
            result=0
            break
        fi
        if (( i < 2 )); then sleep 2; fi
    done
    docker exec "$id" rm /tmp/cql-provider-pending-cqlshrc /tmp/cql-provider-pending-credentials >/dev/null 2>&1 || true
    rm -f "$dir/cqlshrc.pending" "$dir/cqlshrc.pending.credentials"
    return "$result"
}

new_password() {
    python3 - "$1" <<'PYTHON'
import secrets,sys
from pathlib import Path
path = Path(sys.argv[1])
path.write_text(secrets.token_hex(32))
path.chmod(0o600)
PYTHON
}

password_statement() {
    python3 - "$1" "$2" <<'PYTHON'
import sys
from pathlib import Path
action, password_file = sys.argv[1:]
password = Path(password_file).read_text()
if len(password) != 64 or any(c not in '0123456789abcdef' for c in password):
    raise SystemExit('Expected a generated fixture password')
if action == 'create':
    print(f"CREATE ROLE fixture_admin WITH LOGIN = true AND SUPERUSER = true AND PASSWORD = '{password}';")
    print('ALTER ROLE cassandra WITH LOGIN = false;')
else:
    print(f"ALTER ROLE fixture_admin WITH PASSWORD = '{password}';")
PYTHON
}

password_query() {
    local operation=$1 password_file=$2 config=$3 port=$4 statement destination result=0
    statement=$(mktemp "$dir/.password-statement.XXXXXXXX")
    destination="/tmp/$(basename "$statement")"
    password_statement "$operation" "$password_file" > "$statement"
    copy_private_file "$statement" "$destination"
    docker exec "$id" cqlsh --ssl --cqlshrc="$config" localhost "$port" -f "$destination" >/dev/null 2>&1 || result=$?
    docker exec "$id" rm "$destination"
    rm "$statement"
    if (( result == 0 )); then return 0; fi
    echo "Fixture password $operation failed for $engine" >&2
    return 1
}

wait_query() {
    local i
    for ((i=0; i<120; i++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        if [[ $(docker inspect --format '{{.State.Running}}' "$id") != true ]]; then
            echo "Database fixture stopped before CQL readiness for $engine" >&2
            return 1
        fi
        sleep 2
    done
    echo "CQL readiness failed for $engine" >&2
    return 1
}

if [[ $action == stop ]]; then
    if [[ -f $dir/container ]]; then
        id=$(cat "$dir/container")
        [[ $(docker inspect --format '{{index .Config.Labels "cql-provider-fixture"}}' "$id") == "$engine" ]]
        docker rm -fv "$id" >/dev/null
        rm "$dir/container"
    fi
    if [[ -f $dir/network ]]; then
        docker network rm "$(cat "$dir/network")" >/dev/null
        rm "$dir/network"
    fi
    exit 0
fi

if [[ $action == rotate-password ]]; then
    [[ -f $dir/container && -f $dir/auth-mode ]]
    mode=$(cat "$dir/auth-mode")
    [[ $mode == password || $mode == password-mtls ]]
    id=$(cat "$dir/container")
    [[ $(docker inspect --format '{{index .Config.Labels "cql-provider-fixture"}}' "$id") == "$engine" ]]
    owner=$(docker exec "$id" id -u)
    umask 077
    next="$dir/auth/.password-next"
    if [[ -f $next ]]; then
        if probe_password "$next"; then
            mv "$next" "$dir/auth/password"
            copy_cqlshrc "$mode" "$dir/cqlshrc"
            echo "$engine fixture password rotation recovered"
            exit 0
        else
            probe_result=$?
        fi
        if (( probe_result != 1 )); then
            echo 'Fixture password rotation recovery failed' >&2
            exit 1
        fi
        if ! probe_password "$dir/auth/password"; then
            echo 'Fixture password rotation recovery failed' >&2
            exit 1
        fi
    fi
    copy_cqlshrc "$mode" "$dir/cqlshrc"
    if [[ ! -f $next ]]; then new_password "$next"; fi
    # Keep passwords out of process arguments and diagnostics.
    if ! password_query alter "$next" /tmp/cql-provider-cqlshrc 9142; then
        echo 'Fixture password rotation failed' >&2
        exit 1
    fi
    mv "$next" "$dir/auth/password"
    copy_cqlshrc "$mode" "$dir/cqlshrc"
    wait_query docker exec "$id" cqlsh --ssl --cqlshrc=/tmp/cql-provider-cqlshrc localhost 9142 -e 'SELECT release_version FROM system.local;'
    echo "$engine fixture password rotated"
    exit 0
fi
[[ $action == start && ! -e $dir/container && ! -e $dir/network ]]
mode=${4:-certificate}
case $mode in certificate|password|password-mtls) ;; *) exit 2 ;; esac
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir"
umask 077
if [[ -f $dir/engine && $(cat "$dir/engine") != "$engine" ]]; then
    echo 'Fixture directory belongs to a different database engine' >&2
    exit 1
fi
printf '%s\n' "$engine" > "$dir/engine"
rm -f "$dir/auth/username" "$dir/auth/password" "$dir/auth/.password-next" \
    "$dir/cqlshrc.credentials" "$dir/cqlshrc.pending" "$dir/cqlshrc.pending.credentials" \
    "$dir/bootstrap-username" "$dir/bootstrap-password" "$dir/bootstrap-cqlshrc" \
    "$dir/bootstrap-cqlshrc.credentials" "$dir"/.password-statement.*
printf '%s\n' "$mode" > "$dir/auth-mode"
if [[ $mode != certificate ]]; then
    mkdir -p "$dir/auth"
    chmod 700 "$dir/auth"
    printf '%s' fixture_admin > "$dir/auth/username"
    new_password "$dir/auth/password"
fi
tls="$dir/tls"
mkdir -p "$tls"
chmod 700 "$tls"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-ca -keyout "$dir/ca.key" -out "$tls/ca.crt" 2>/dev/null
for name in server client; do
    cn=$engine
    if [[ $name == client ]]; then cn=cassandra; fi
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$cn" -keyout "$tls/$name.key" -out "$dir/$name.csr" 2>/dev/null
    if [[ $name == server ]]; then
        printf 'subjectAltName=DNS:localhost,DNS:%s.cql-tests.svc,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$engine" > "$dir/ext"
    else
        printf 'subjectAltName=URI:spiffe://example.org/database-admin\nextendedKeyUsage=clientAuth\n' > "$dir/ext"
    fi
    openssl x509 -req -days 1 -in "$dir/$name.csr" -CA "$tls/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -extfile "$dir/ext" -out "$tls/$name.crt" 2>/dev/null
done

network="cql-fixture-$engine-$$-$RANDOM"
docker network create --label cql-provider-fixture="$engine" "$network" > "$dir/network"
case $engine in
scylla)
    id=$(docker create --network "$network" --label cql-provider-fixture="$engine" -p 127.0.0.1::9142 --entrypoint /usr/bin/scylla "$image" --smp 1 --memory 800M --overprovisioned --developer-mode 1 --options-file /etc/scylla/scylla.yaml)
    ;;
cassandra)
    id=$(docker create --network "$network" --label cql-provider-fixture="$engine" -p 127.0.0.1::9142 -e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=100M "$image")
    ;;
esac
printf '%s\n' "$id" > "$dir/container"
docker cp "$id:/etc/$engine/$engine.yaml" "$dir/base.yaml"

if [[ $engine == cassandra && $mode == certificate ]]; then
    # Seed Cassandra's certificate-to-role mapping on an isolated, unpublished
    # bootstrap listener. Only the TLS listener is ever forwarded to the host.
    docker start "$id" >/dev/null
    wait_query docker exec "$id" cqlsh -e 'SELECT release_version FROM system.local;'
    docker exec "$id" cqlsh -e "INSERT INTO system_auth.roles (role,is_superuser,can_login) VALUES ('fixture_admin',true,true); INSERT INTO system_auth.identity_to_role (identity,role) VALUES ('spiffe://example.org/database-admin','fixture_admin');"
    docker stop -t 25 "$id" >/dev/null
fi

write_config() {
    local port=$1 client_auth=$2
    if [[ $engine == cassandra ]]; then
    python3 - "$dir/base.yaml" "$dir/database.yaml" "$mode" "$port" "$client_auth" <<'PY'
import re,sys
from pathlib import Path
mode, port, client_auth = sys.argv[3:]
s=Path(sys.argv[1]).read_text()
authenticator = '''authenticator:
  class_name: org.apache.cassandra.auth.MutualTlsAuthenticator
  parameters:
    validator_class_name: org.apache.cassandra.auth.SpiffeCertificateValidator''' if mode == 'certificate' else 'authenticator: PasswordAuthenticator'
s=re.sub(r'^authenticator:.*$', authenticator, s,flags=re.M)
s=re.sub(r'^authorizer:.*$', 'authorizer: CassandraAuthorizer', s, flags=re.M)
s=re.sub(r'^native_transport_port:.*$', 'native_transport_port: '+port, s, flags=re.M)
s=re.sub(r'^client_encryption_options:.*?(?=^[a-z_]+:)', f'''client_encryption_options:
  enabled: true
  optional: false
  require_client_auth: {client_auth}
  ssl_context_factory:
    class_name: org.apache.cassandra.security.PEMBasedSslContextFactory
  keystore: /cql-test-tls/server.pem
  truststore: /cql-test-tls/ca.crt
''',s,flags=re.M|re.S)
Path(sys.argv[2]).write_text(s)
PY
    chmod 644 "$dir/database.yaml"
    docker cp "$dir/database.yaml" "$id:/etc/cassandra/cassandra.yaml"

    else
    python3 - "$dir/base.yaml" "$dir/database.yaml" "$mode" "$port" "$client_auth" <<'PY'
import re,sys
from pathlib import Path
mode, port, client_auth = sys.argv[3:]
s=Path(sys.argv[1]).read_text()
for key in ('authenticator','authorizer','native_transport_port','listen_address','rpc_address','broadcast_rpc_address','broadcast_address','client_encryption_options','auth_certificate_role_queries'):
    s=re.sub(r'^'+key+r':[^\n]*(?:\n(?:[ \t]+[^\n]*|\#.*))*','',s,flags=re.M)
s+='''
listen_address: 0.0.0.0
rpc_address: 0.0.0.0
broadcast_address: 127.0.0.1
broadcast_rpc_address: 127.0.0.1
authorizer: CassandraAuthorizer
'''
s += f'native_transport_port: {port}\n'
if mode == 'certificate':
    s += '''authenticator: com.scylladb.auth.CertificateAuthenticator
auth_certificate_role_queries:
  - source: SUBJECT
    query: 'CN\\s*=\\s*([^,\\s]+)'
'''
else:
    s += 'authenticator: org.apache.cassandra.auth.PasswordAuthenticator\n'
s += f'''client_encryption_options:
  enabled: true
  require_client_auth: {client_auth}
  certificate: /cql-test-tls/server.crt
  keyfile: /cql-test-tls/server.key
  truststore: /cql-test-tls/ca.crt
'''
Path(sys.argv[2]).write_text(s)
PY
    chmod 644 "$dir/database.yaml"
    docker cp "$dir/database.yaml" "$id:/etc/scylla/scylla.yaml"
    fi
}
# Cassandra's PEM keystore contains both the private key and the certificate.
cat "$tls/server.key" "$tls/server.crt" > "$dir/server.pem"
owner=$(docker run --rm --entrypoint id "$image" -u "$engine")
python3 - "$tls" "$dir/server.pem" "$owner" <<'PYTHON' | docker cp -a - "$id:/"
import sys
import tarfile
from pathlib import Path

tls_dir, server_pem = map(Path, sys.argv[1:3])
owner = int(sys.argv[3])
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
    directory = tarfile.TarInfo("cql-test-tls")
    directory.type = tarfile.DIRTYPE
    directory.uid = directory.gid = owner
    directory.mode = 0o700
    archive.addfile(directory)
    for file in [*tls_dir.iterdir(), server_pem]:
        entry = archive.gettarinfo(str(file), arcname="cql-test-tls/" + file.name)
        entry.uid = entry.gid = owner
        entry.uname = entry.gname = ""
        entry.mode = 0o600
        with file.open("rb") as content:
            archive.addfile(entry, content)
PYTHON
if [[ $mode != certificate ]]; then
    # Bootstrap on an internal TLS listener requiring the generated client certificate.
    # The published listener is not started until its random credentials are installed.
    write_config 19442 true
    owner=$(docker run --rm --entrypoint id "$image" -u)
    printf '%s' cassandra > "$dir/bootstrap-username"
    printf '%s' cassandra > "$dir/bootstrap-password"
    copy_cqlshrc password-mtls "$dir/bootstrap-cqlshrc" "$dir/bootstrap-password" "$dir/bootstrap-username"
    docker start "$id" >/dev/null
    wait_query docker exec "$id" cqlsh --ssl --cqlshrc=/tmp/cql-provider-cqlshrc localhost 19442 -e 'SELECT release_version FROM system.local;'
    if ! password_query create "$dir/auth/password" /tmp/cql-provider-cqlshrc 19442; then
        echo 'Fixture password bootstrap failed' >&2
        exit 1
    fi
    rm "$dir/bootstrap-cqlshrc" "$dir/bootstrap-cqlshrc.credentials" "$dir/bootstrap-username" "$dir/bootstrap-password"
    docker stop -t 25 "$id" >/dev/null
fi
owner=$(docker run --rm --entrypoint id "$image" -u)
client_auth=true
if [[ $mode == password ]]; then client_auth=false; fi
write_config 9142 "$client_auth"
copy_cqlshrc "$mode" "$dir/cqlshrc"
docker start "$id" >/dev/null
port=$(docker port "$id" 9142/tcp)
printf '%s\n' "${port##*:}" > "$dir/port"
args=(--ssl --cqlshrc=/tmp/cql-provider-cqlshrc)
if [[ $engine == cassandra && $mode == certificate ]]; then
    # cqlsh needs a SASL response even though Cassandra authenticates the SPIFFE certificate.
    args+=(-u certificate -p ignored)
fi
wait_query docker exec "$id" cqlsh "${args[@]}" localhost 9142 -e 'SELECT release_version FROM system.local;'
echo "$engine fixture ready ($mode)"
