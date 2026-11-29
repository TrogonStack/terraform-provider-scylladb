#!/usr/bin/env bash
# Start or remove an isolated, certificate-authenticated CQL database.
set -euo pipefail

action=${1:?expected start or stop}
engine=${2:?expected cassandra or scylla}
dir=${3:?expected a private fixture directory}
case $engine in
    cassandra) image=cassandra:5.0.9 ;;
    scylla) image=scylladb/scylla:2026.1.15 ;;
    *) exit 2 ;;
esac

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
[[ $action == start && ! -e $dir/container ]]
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
chmod 700 "$dir"
umask 077
tls="$dir/tls"
mkdir "$tls"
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

wait_query() {
    local i
    for ((i=0; i<120; i++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    echo "CQL startup failed for $engine" >&2
    return 1
}

if [[ $engine == cassandra ]]; then
    # Seed Cassandra's certificate-to-role mapping on an isolated, unpublished
    # bootstrap listener. Only the TLS listener is ever forwarded to the host.
    docker cp "$id:/etc/cassandra/cassandra.yaml" "$dir/base.yaml"
    docker start "$id" >/dev/null
    wait_query docker exec "$id" cqlsh -e 'SELECT release_version FROM system.local;'
    docker exec "$id" cqlsh -e "INSERT INTO system_auth.roles (role,is_superuser,can_login) VALUES ('fixture_admin',true,true); INSERT INTO system_auth.identity_to_role (identity,role) VALUES ('spiffe://example.org/database-admin','fixture_admin');"
    docker stop -t 25 "$id" >/dev/null
    python3 - "$dir/base.yaml" "$dir/database.yaml" <<'PY'
import re,sys
from pathlib import Path
s=Path(sys.argv[1]).read_text()
s=re.sub(r'^authenticator:.*$', '''authenticator:
  class_name: org.apache.cassandra.auth.MutualTlsAuthenticator
  parameters:
    validator_class_name: org.apache.cassandra.auth.SpiffeCertificateValidator''', s,flags=re.M)
s=re.sub(r'^authorizer:.*$', 'authorizer: CassandraAuthorizer', s, flags=re.M)
s=re.sub(r'^native_transport_port:.*$', 'native_transport_port: 9142', s, flags=re.M)
s=re.sub(r'^client_encryption_options:.*?(?=^[a-z_]+:)', '''client_encryption_options:
  enabled: true
  optional: false
  require_client_auth: true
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
    docker cp "$id:/etc/scylla/scylla.yaml" "$dir/base.yaml"
    python3 - "$dir/base.yaml" "$dir/database.yaml" <<'PY'
import re,sys
from pathlib import Path
s=Path(sys.argv[1]).read_text()
for key in ('authenticator','authorizer','native_transport_port','listen_address','rpc_address','broadcast_rpc_address','broadcast_address','client_encryption_options','auth_certificate_role_queries'):
    s=re.sub(r'^'+key+r':[^\n]*(?:\n(?:[ \t]+[^\n]*|\#.*))*','',s,flags=re.M)
s+='''
listen_address: 0.0.0.0
rpc_address: 0.0.0.0
broadcast_address: 127.0.0.1
broadcast_rpc_address: 127.0.0.1
native_transport_port: 9142
authenticator: com.scylladb.auth.CertificateAuthenticator
authorizer: CassandraAuthorizer
auth_certificate_role_queries:
  - source: SUBJECT
    query: 'CN\\s*=\\s*([^,\\s]+)'
client_encryption_options:
  enabled: true
  require_client_auth: true
  certificate: /cql-test-tls/server.crt
  keyfile: /cql-test-tls/server.key
  truststore: /cql-test-tls/ca.crt
'''
Path(sys.argv[2]).write_text(s)
PY
    chmod 644 "$dir/database.yaml"
    docker cp "$dir/database.yaml" "$id:/etc/scylla/scylla.yaml"
fi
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
cat > "$dir/cqlshrc" <<'CFG'
[ssl]
validate=true
certfile=/cql-test-tls/ca.crt
usercert=/cql-test-tls/client.crt
userkey=/cql-test-tls/client.key
CFG
chmod 644 "$dir/cqlshrc"
docker cp "$dir/cqlshrc" "$id:/tmp/cql-provider-cqlshrc"
docker start "$id" >/dev/null
port=$(docker port "$id" 9142/tcp)
printf '%s\n' "${port##*:}" > "$dir/port"
args=(--ssl --cqlshrc=/tmp/cql-provider-cqlshrc)
if [[ $engine == cassandra ]]; then
    # cqlsh needs a SASL response even though Cassandra authenticates the SPIFFE certificate.
    args+=(-u certificate -p ignored)
fi
wait_query docker exec "$id" cqlsh "${args[@]}" localhost 9142 -e 'SELECT release_version FROM system.local;'
echo "$engine fixture ready"
