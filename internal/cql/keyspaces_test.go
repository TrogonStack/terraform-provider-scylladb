package cql

import (
	"maps"
	"math"
	"strings"
	"testing"
)

func tabletFlag(value bool) *bool { return &value }

func keyspaceDefinition() KeyspaceDefinition {
	return KeyspaceDefinition{Name: "warehouse", DurableWrites: true, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 3}}}
}

func TestKeyspaceValidation(t *testing.T) {
	for _, name := range []string{"warehouse", "MixedCase", "01_data", strings.Repeat("a", 48)} {
		if err := ValidateKeyspaceName(name); err != nil {
			t.Errorf("valid keyspace: %v", err)
		}
	}
	for _, name := range []string{"", strings.Repeat("a", 49), "schema.name", "a b", "a\"b", "a';DROP ROLE", "system", "SYSTEM_AUTH", "system_schema"} {
		if err := ValidateKeyspaceName(name); err == nil {
			t.Error("invalid or system keyspace accepted")
		}
	}
	for _, replication := range []Replication{
		{}, {Class: "LocalStrategy"},
		{Class: NetworkTopologyStrategy},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 0}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": -1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": math.MaxInt32 + 1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"": 1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region\x00": 1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"class": 1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"replication_factor": 1}},
		{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 1}, ReplicationFactor: 1},
		{Class: SimpleStrategy},
		{Class: SimpleStrategy, ReplicationFactor: -1},
		{Class: SimpleStrategy, ReplicationFactor: math.MaxInt32 + 1},
		{Class: SimpleStrategy, ReplicationFactor: 1, Datacenters: map[string]int64{"region-a": 1}},
	} {
		if err := replication.Validate(); err == nil {
			t.Error("invalid replication accepted")
		}
	}
	simple := KeyspaceDefinition{Name: "warehouse", Replication: Replication{Class: SimpleStrategy, ReplicationFactor: 1}, Tablets: tabletFlag(true)}
	if err := simple.Validate(); err == nil {
		t.Fatal("tablets accepted with SimpleStrategy")
	}
}

func TestKeyspaceStatementsEscapeDatacenterValuesAndPreserveUnmanagedTablets(t *testing.T) {
	definition := keyspaceDefinition()
	definition.Replication.Datacenters = map[string]int64{"zeta": 2, "region'one": 3}
	query, err := definition.createStatement()
	if err != nil {
		t.Fatal(err)
	}
	want := `CREATE KEYSPACE "warehouse" WITH replication = {'class': 'NetworkTopologyStrategy', 'region''one': '3', 'zeta': '2'} AND durable_writes = true`
	if query != want {
		t.Fatalf("incorrect keyspace statement: %s", query)
	}
	definition.Tablets = tabletFlag(false)
	query, err = definition.createStatement()
	if err != nil || !strings.HasSuffix(query, " AND tablets = {'enabled': false}") {
		t.Fatalf("explicit tablet statement: %v", err)
	}
	current := definition
	current.Tablets = tabletFlag(true)
	definition.Tablets = nil
	query, err = definition.updateStatement(current)
	if err != nil || query != "" {
		t.Fatalf("omitted tablets did not preserve current mode: %v", err)
	}
	definition.DurableWrites = false
	query, err = definition.updateStatement(current)
	if err != nil || query != `ALTER KEYSPACE "warehouse" WITH durable_writes = false` {
		t.Fatalf("durability update included unnecessary replication or tablet changes: %v", err)
	}
}

func TestTabletKeyspaceUpdateBoundaries(t *testing.T) {
	current := keyspaceDefinition()
	current.Tablets = tabletFlag(true)
	current.Replication.Datacenters["region-b"] = 3
	for _, tc := range []struct {
		name  string
		next  KeyspaceDefinition
		valid bool
	}{
		{"unchanged", current, true},
		{"increase one", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 4, "region-b": 3}}}, true},
		{"decrease one", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 2, "region-b": 3}}}, true},
		{"increase two", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 5, "region-b": 3}}}, false},
		{"two datacenters", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 4, "region-b": 2}}}, false},
		{"remove datacenter", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: NetworkTopologyStrategy, Datacenters: map[string]int64{"region-a": 3}}}, false},
		{"strategy change", KeyspaceDefinition{Name: current.Name, Replication: Replication{Class: SimpleStrategy, ReplicationFactor: 3}}, false},
		{"disable tablets", KeyspaceDefinition{Name: current.Name, Replication: current.Replication, Tablets: tabletFlag(false)}, false},
		{"rename", KeyspaceDefinition{Name: "another", Replication: current.Replication}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.next.ValidateUpdate(current); (err == nil) != tc.valid {
				t.Fatalf("tablet transition validity: %v", err)
			}
		})
	}
	unsupported := keyspaceDefinition()
	next := unsupported
	next.Tablets = tabletFlag(false)
	if err := next.ValidateUpdate(unsupported); err == nil {
		t.Fatal("explicit tablets accepted on a database without tablet metadata")
	}
}

func TestKeyspaceReplicationReadback(t *testing.T) {
	for _, input := range []map[string]string{
		{"class": "org.apache.cassandra.locator.NetworkTopologyStrategy", "region-a": "3"},
		{"class": "NetworkTopologyStrategy", "region-a": "3"},
	} {
		got, err := parseReplication(input)
		if err != nil || got.Class != NetworkTopologyStrategy || !maps.Equal(got.Datacenters, map[string]int64{"region-a": 3}) {
			t.Fatalf("replication readback: %v", err)
		}
	}
	got, err := parseReplication(map[string]string{"class": "org.apache.cassandra.locator.SimpleStrategy", "replication_factor": "2"})
	if err != nil || got.ReplicationFactor != 2 || got.Datacenters != nil {
		t.Fatal("SimpleStrategy readback failed")
	}
	for _, input := range []map[string]string{
		nil, {}, {"class": "LocalStrategy"},
		{"class": "NetworkTopologyStrategy", "region-a": "3/1"},
		{"class": "NetworkTopologyStrategy", "region-a": "0"},
		{"class": "SimpleStrategy", "unexpected": "1"},
	} {
		if _, err := parseReplication(input); err == nil {
			t.Fatal("unsupported remote replication was accepted")
		}
	}
}
