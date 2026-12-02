#!/usr/bin/env bash
set -euo pipefail

if (( $# == 0 )); then set -- cassandra scylla; fi
modes=(certificate password password-mtls)
if [[ -n ${CQL_AUTH_MODE:-} ]]; then modes=("$CQL_AUTH_MODE"); fi
for mode in "${modes[@]}"; do
    case "$mode" in certificate|password|password-mtls) ;; *) echo 'Unknown fixture authentication mode' >&2; exit 2 ;; esac
done
scratch=$(mktemp -d)
cleanup() {
    local result=$?
    trap - EXIT
    set +e
    for name in cassandra scylla; do
        test/integration/fixture.sh stop "$name" "$scratch/$name" || result=1
    done
    rm -rf "$scratch"
    exit "$result"
}
trap cleanup EXIT

go build -trimpath -o "$scratch/provider" .
for db in "$@"; do
    case "$db" in
        cassandra) auth_keyspace=system_auth ;;
        scylla) auth_keyspace=system ;;
        *) echo 'Unknown fixture database engine' >&2; exit 2 ;;
    esac
    for mode in "${modes[@]}"; do
        fixture="$scratch/$db"
        test/integration/fixture.sh start "$db" "$fixture" "$mode"
        certificate="$fixture/tls/client.crt"
        private_key="$fixture/tls/client.key"
        username_file="" password_file="" auth_mode=certificate
        if [[ $mode != certificate ]]; then
            username_file="$fixture/auth/username"
            password_file="$fixture/auth/password"
            auth_mode=password
        fi
        if [[ $mode == password ]]; then certificate="" private_key=""; fi
        SCYLLADB_CQL_TEST_HOST="localhost:$(cat "$fixture/port")" \
        SCYLLADB_CQL_TEST_AUTH_KEYSPACE="$auth_keyspace" \
        SCYLLADB_CQL_TEST_CA="$fixture/tls/ca.crt" \
        SCYLLADB_CQL_TEST_CERT="$certificate" \
        SCYLLADB_CQL_TEST_KEY="$private_key" \
        SCYLLADB_CQL_TEST_AUTH_MODE="$auth_mode" \
        SCYLLADB_CQL_TEST_USERNAME_FILE="$username_file" \
        SCYLLADB_CQL_TEST_PASSWORD_FILE="$password_file" \
            go test -count=1 -v -run '^TestLive' ./internal/cql
        test/integration/terraform.sh "$db" "$fixture" "$scratch/provider"
        test/integration/keyspace.sh "$db" "$fixture" "$scratch/provider"
        test/integration/role-password.sh "$db" "$fixture" "$scratch/provider"
        test/integration/fixture.sh stop "$db" "$fixture"
        echo "CQL and Terraform lifecycle passed for $db/$mode."
    done
done
