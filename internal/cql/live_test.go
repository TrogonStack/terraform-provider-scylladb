package cql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLive_CQL creates its own keyspace and roles. All-keyspace grants only touch its new grantee.
func TestLive_CQL(t *testing.T) {
	host := os.Getenv("SCYLLADB_CQL_TEST_HOST")
	if host == "" {
		t.Skip("set SCYLLADB_CQL_TEST_HOST and certificate paths for a disposable test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cfg := Config{Host: host, CAFile: os.Getenv("SCYLLADB_CQL_TEST_CA"), CertFile: os.Getenv("SCYLLADB_CQL_TEST_CERT"), KeyFile: os.Getenv("SCYLLADB_CQL_TEST_KEY"), SystemAuthKeyspace: os.Getenv("SCYLLADB_CQL_TEST_AUTH_KEYSPACE")}
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var salt [8]byte
	_, err = rand.Read(salt[:])
	must(err)
	name := "provider_cql_" + hex.EncodeToString(salt[:])
	ks := Target{Kind: Keyspace, Keyspace: name}
	table := Target{Kind: Table, Keyspace: name, Table: "items"}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		query := "DROP KEYSPACE IF EXISTS " + quoted(name)
		if err := client.session.Query(query).ExecContext(cleanup); err != nil {
			if retryErr := client.session.Query(query).ExecContext(cleanup); retryErr != nil {
				t.Errorf("drop test keyspace %q: %v, retry: %v", name, err, retryErr)
			}
		}
	})
	must(client.session.Query("CREATE KEYSPACE " + quoted(name) + " WITH replication = {'class':'NetworkTopologyStrategy', 'replication_factor':1}").ExecContext(ctx))
	must(client.session.Query("CREATE TABLE " + quoted(name) + ".items (id int PRIMARY KEY)").ExecContext(ctx))
	t.Run("custom authorization keyspace", func(t *testing.T) {
		check := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		check(client.session.Query("CREATE TABLE " + quoted(name) + ".roles (role text PRIMARY KEY, can_login boolean, is_superuser boolean, member_of set<text>)").ExecContext(ctx))
		check(client.session.Query("CREATE TABLE " + quoted(name) + ".role_permissions (role text, resource text, permissions set<text>, PRIMARY KEY (role,resource))").ExecContext(ctx))
		check(client.session.Query("INSERT INTO "+quoted(name)+".roles (role,can_login,is_superuser) VALUES (?,?,?)", "fixture", true, false).ExecContext(ctx))
		check(client.session.Query("INSERT INTO "+quoted(name)+".role_permissions (role,resource,permissions) VALUES (?,?,?)", "fixture", ks.resource(), []string{"SELECT"}).ExecContext(ctx))
		cfg.SystemAuthKeyspace = strings.ToUpper(name)
		custom, err := Open(ctx, cfg)
		check(err)
		t.Cleanup(custom.Close)
		r, exists, err := custom.GetRole(ctx, "fixture")
		check(err)
		if !exists || !r.Login {
			t.Fatal("custom role table was not observed")
		}
		got, err := custom.GetBindings(ctx, ks)
		check(err)
		if !slices.Equal(got["fixture"], []string{"SELECT"}) {
			t.Fatalf("custom privileges: %v", got)
		}
		normal, err := client.ExpandPrivileges(ctx, ks, []string{AllPermissions})
		check(err)
		overridden, err := custom.ExpandPrivileges(ctx, ks, []string{AllPermissions})
		check(err)
		if !slices.Equal(normal, overridden) {
			t.Fatal("custom authorization keyspace changed engine detection")
		}
	})
	for _, name := range []string{name + "_parent", name + "_role"} {
		must(client.CreateRole(ctx, Role{Name: name}))
		t.Cleanup(func() {
			if err := client.DeleteRole(ctx, name); err != nil {
				t.Error(err)
			}
		})
	}
	role, parent := name+"_role", name+"_parent"
	must(client.session.Query("GRANT " + quoted(parent) + " TO " + quoted(role)).ExecContext(ctx))
	must(client.UpdateRole(ctx, Role{Name: role, Login: true}))
	got, exists, err := client.GetRole(ctx, role)
	must(err)
	if !exists || !got.Login || got.Superuser || !slices.Equal(got.MemberOf, []string{parent}) {
		t.Fatalf("role observation: %+v %v", got, exists)
	}
	for _, target := range []Target{{Kind: AllKeyspaces}, ks, table} {
		grant := Grant{role, target, AllPermissions}
		must(client.Grant(ctx, grant))
		all, err := client.ExpandPrivileges(ctx, target, []string{AllPermissions})
		must(err)
		actual, err := client.ListGrants(ctx, role, target)
		must(err)
		if !slices.Equal(actual, all) {
			t.Fatalf("native ALL on %s: live %v, expected %v", target.Kind, actual, all)
		}
		must(client.Revoke(ctx, Grant{role, target, "MODIFY"}))
		full, err := client.HasGrant(ctx, grant)
		must(err)
		if full {
			t.Fatal("partial revoke still appears as ALL")
		}
		scylla, err := client.TargetExists(ctx, Target{Kind: Table, Keyspace: "system", Table: "versions"})
		must(err)
		separateVector := target.Kind == AllKeyspaces && scylla
		if separateVector {
			must(client.Grant(ctx, Grant{role, target, "VECTOR_SEARCH_INDEXING"}))
		}
		must(client.Revoke(ctx, grant))
		if separateVector {
			retained, err := client.HasGrant(ctx, Grant{role, target, "VECTOR_SEARCH_INDEXING"})
			must(err)
			if !retained {
				t.Fatal("native ALL revoked an independently granted indexing privilege")
			}
			must(client.Revoke(ctx, Grant{role, target, "VECTOR_SEARCH_INDEXING"}))
		}
		actual, err = client.ListGrants(ctx, role, target)
		must(err)
		if len(actual) != 0 {
			t.Fatalf("revoke after partial removal left %v", actual)
		}
	}
	// Keep pre-existing native grants on this new object, including any granted automatically to its creator.
	original, err := client.GetBindings(ctx, ks)
	must(err)
	desired := maps.Clone(original)
	desired[role] = []string{"MODIFY", "SELECT"}
	must(client.ReconcileBindings(ctx, ks, desired))
	must(client.Grant(ctx, Grant{role, table, "SELECT"}))
	must(client.Revoke(ctx, Grant{role, ks, "SELECT"}))
	actual, err := client.GetBindings(ctx, ks)
	must(err)
	if !slices.Equal(actual[role], []string{"MODIFY"}) {
		t.Fatalf("partial revoke lost remaining grants: %v", actual[role])
	}
	must(client.ReconcileBindings(ctx, ks, desired))
	must(client.ReconcileBindings(ctx, ks, desired))
	must(client.ReconcileBindings(ctx, ks, original))
	other, err := client.HasGrant(ctx, Grant{role, table, "SELECT"})
	must(err)
	if !other {
		t.Fatal("reconciliation changed another target")
	}
	perms, err := client.ListGrants(ctx, role, ks)
	must(err)
	if len(perms) > 0 {
		t.Fatalf("removed binding still has %v", perms)
	}
}
