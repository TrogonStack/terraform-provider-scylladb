#!/usr/bin/env bash
set -euo pipefail

if (( $# == 0 )); then set -- cassandra scylla; fi
scratch=$(mktemp -d)
cleanup() {
    for name in cassandra scylla; do
        test/integration/fixture.sh stop "$name" "$scratch/$name"
    done
    rm -rf "$scratch"
}
trap cleanup EXIT

go build -trimpath -o "$scratch/provider" .
for db in "$@"; do
    fixture="$scratch/$db"
    test/integration/fixture.sh start "$db" "$fixture"
    case "$db" in
        cassandra) auth_keyspace=system_auth ;;
        scylla) auth_keyspace=system ;;
    esac
    SCYLLADB_CQL_TEST_HOST="localhost:$(cat "$fixture/port")" \
    SCYLLADB_CQL_TEST_AUTH_KEYSPACE="$auth_keyspace" \
    SCYLLADB_CQL_TEST_CA="$fixture/tls/ca.crt" \
    SCYLLADB_CQL_TEST_CERT="$fixture/tls/client.crt" \
    SCYLLADB_CQL_TEST_KEY="$fixture/tls/client.key" \
        go test -count=1 -v -run '^TestLive' ./internal/cql
    test/integration/terraform.sh "$db" "$fixture" "$scratch/provider"
    test/integration/fixture.sh stop "$db" "$fixture"
done
