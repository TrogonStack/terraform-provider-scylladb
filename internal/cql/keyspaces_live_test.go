package cql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

func TestLive_KeyspaceLifecycleAndTablets(t *testing.T) {
	if os.Getenv("SCYLLADB_CQL_TEST_HOST") == "" {
		t.Skip("requires a disposable authenticated test database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	client, err := Open(ctx, liveConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "keyspace_" + hex.EncodeToString(suffix[:])
	var datacenter string
	if err := client.session.Query("SELECT data_center FROM system.local WHERE key = ?", "local").ScanContext(ctx, &datacenter); err != nil {
		t.Fatal("could not read fixture datacenter")
	}
	tabletsSupported, err := client.supportsTablets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	definition := KeyspaceDefinition{Name: name, DurableWrites: true, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{datacenter: 1}}}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		if err := client.DeleteKeyspace(cleanup, name); err != nil {
			t.Error(err)
		}
	})
	if err := client.CreateKeyspace(ctx, definition); err != nil {
		t.Fatal(err)
	}
	observed, found, err := client.GetKeyspace(ctx, name)
	if err != nil || !found || !observed.DurableWrites || observed.Replication.Datacenters[datacenter] != 1 {
		t.Fatalf("created keyspace readback: found=%t error=%v", found, err)
	}
	definition.DurableWrites = false
	if err := client.UpdateKeyspace(ctx, definition); err != nil {
		t.Fatal(err)
	}
	if err := client.session.Query("ALTER KEYSPACE " + quoted(name) + " WITH durable_writes = true").ExecContext(ctx); err != nil {
		t.Fatal(err)
	}
	observed, found, err = client.GetKeyspace(ctx, name)
	if err != nil || !found || !observed.DurableWrites {
		t.Fatal("external durability drift was not observed")
	}
	if err := client.UpdateKeyspace(ctx, definition); err != nil {
		t.Fatal(err)
	}
	observed, found, err = client.GetKeyspace(ctx, name)
	if err != nil || !found || observed.DurableWrites {
		t.Fatal("durability drift was not reconciled")
	}
	if err := client.DeleteKeyspace(ctx, name); err != nil {
		t.Fatal(err)
	}
	if _, found, err := client.GetKeyspace(ctx, name); err != nil || found {
		t.Fatal("dropped keyspace remained observable")
	}
	definition.DurableWrites = true
	definition.Tablets = tabletFlag(false)
	if !tabletsSupported {
		if err := client.CreateKeyspace(ctx, definition); err == nil {
			t.Fatal("Cassandra accepted an explicit tablet option")
		}
		return
	}
	for _, enabled := range []bool{false, true} {
		definition.Tablets = &enabled
		if err := client.CreateKeyspace(ctx, definition); err != nil {
			t.Fatal(err)
		}
		observed, found, err := client.GetKeyspace(ctx, name)
		if err != nil || !found || observed.Tablets == nil || *observed.Tablets != enabled {
			t.Fatal("tablet metadata did not reflect the requested mode")
		}
		other := !enabled
		definition.Tablets = &other
		if err := client.UpdateKeyspace(ctx, definition); err == nil {
			t.Fatal("an existing keyspace changed tablet mode")
		}
		if err := client.DeleteKeyspace(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
}
