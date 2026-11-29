package cql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/apache/cassandra-gocql-driver/v2"
	"net"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestAuthorizationKeyspace(t *testing.T) {
	for input, want := range map[string]string{"": "system", "System_Auth": "system_auth", "Custom2_Auth": "custom2_auth"} {
		got, err := authorizationKeyspace(input)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"sys.tem", "system; DROP", "leading space", "_auth", "quoted\"name", "role--comment", "system\n"} {
		if _, err := authorizationKeyspace(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestEndpoint(t *testing.T) {
	for _, tc := range []struct {
		value, host string
		port        int
	}{
		{"db.example", "db.example", 9042}, {"db.example:9142", "db.example", 9142}, {"::1", "::1", 9042}, {"[2001:db8::1]:9142", "2001:db8::1", 9142},
	} {
		name, port, err := endpoint(tc.value)
		if err != nil || name != tc.host || port != tc.port {
			t.Fatalf("endpoint(%q) = %q, %d, %v", tc.value, name, port, err)
		}
	}
	for _, value := range []string{"", ":9042", "host:0", "host:notaport", "host:65536", "https://db.example"} {
		if _, _, err := endpoint(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}

func TestTLSRequiresVerifiedServerAndClientCertificateExchange(t *testing.T) {
	for _, tc := range []struct {
		name, serverName string
		auth             tls.ClientAuthType
		success          bool
	}{
		{"mutual TLS", "example.com", tls.RequireAnyClientCert, true},
		{"server only", "example.com", tls.NoClientCert, false},
		{"wrong DNS name", "wrong.example", tls.RequireAnyClientCert, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tc.auth}
			server.StartTLS()
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			address := server.Listener.Addr().(*net.TCPAddr)
			host, err := gocql.NewHostInfoFromAddrPort(address.IP, address.Port)
			if err != nil {
				t.Fatal(err)
			}
			dialer := verifiedTLSDialer{serverName: tc.serverName, roots: roots, cert: server.TLS.Certificates[0], timeout: time.Second}
			conn, err := dialer.DialHost(t.Context(), host)
			if conn != nil {
				_ = conn.Conn.Close()
			}
			if tc.success != (err == nil) {
				t.Fatalf("TLS verification: %v", err)
			}
		})
	}
}

func TestCertificateNegotiation(t *testing.T) {
	auth := certificateAuthenticator{}
	for _, class := range []string{"org.apache.cassandra.auth.MutualTlsAuthenticator", "org.apache.cassandra.auth.MutualTlsWithPasswordFallbackAuthenticator"} {
		token, next, err := auth.Challenge([]byte(class))
		if token == nil || len(token) != 0 || err != nil {
			t.Fatalf("invalid certificate response: %v", err)
		}
		if _, _, err := next.Challenge(nil); err == nil {
			t.Fatal("accepted a second challenge")
		}
		if err := next.Success(nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := auth.Challenge([]byte("org.apache.cassandra.auth.PasswordAuthenticator")); err == nil {
		t.Fatal("accepted password authentication")
	}
	if _, err := Open(canceledContext(), Config{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled open: %v", err)
	}
}

func canceledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestTargetBoundaries(t *testing.T) {
	ks := Target{Kind: Keyspace, Keyspace: "Mixed Case"}
	table := Target{Kind: Table, Keyspace: "mixedCase", Table: "a\"b"}
	if table.clause() != "TABLE \"mixedCase\".\"a\"\"b\"" || table.resource() != "data/mixedCase/a\"b" {
		t.Fatalf("incorrect target encoding %q %q", table.clause(), table.resource())
	}
	if err := ks.ValidatePrivilege("CREATE"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"DESCRIBE", "CREATE", "VECTOR_SEARCH_INDEXING", "SELECT; DROP", "select"} {
		if err := table.ValidatePrivilege(p); err == nil {
			t.Errorf("accepted %q on TABLE", p)
		}
	}
	for _, target := range []Target{{}, {Kind: AllKeyspaces, Keyspace: "extra"}, {Kind: Table, Keyspace: "ks"}, {Kind: Keyspace, Keyspace: "ks", Table: "extra"}, {Kind: Table, Keyspace: "ks", Table: "*"}, {Kind: Keyspace, Keyspace: "ks/table"}} {
		if err := target.Validate(); err == nil {
			t.Errorf("accepted target %+v", target)
		}
	}
}

func TestBindingChanges(t *testing.T) {
	target := Target{Kind: Keyspace, Keyspace: "subset"}
	actual := map[string][]string{"replace": {"SELECT", "MODIFY"}, "same": {"ALTER"}, "extra": {"SELECT"}}
	desired := map[string][]string{"replace": {"MODIFY", "CREATE"}, "same": {"ALTER"}, "new": {"DROP", "DROP"}}
	add, remove, err := bindingChanges(target, desired, actual)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(add, []Grant{{"new", target, "DROP"}, {"replace", target, "CREATE"}}) || !reflect.DeepEqual(remove, []Grant{{"extra", target, "SELECT"}, {"replace", target, "SELECT"}}) {
		t.Fatalf("add %v, remove %v", add, remove)
	}
	add, remove, err = bindingChanges(target, desired, desired)
	if err != nil || len(add)+len(remove) != 0 {
		t.Fatalf("stable desired state produced %v %v %v", add, remove, err)
	}
	actual["unknown"] = []string{"FUTURE_PERMISSION"}
	if _, _, err := bindingChanges(target, desired, actual); err == nil {
		t.Error("unknown server permission must fail before mutations")
	}
}

func TestNativeAllPermissions(t *testing.T) {
	for _, tc := range []struct {
		scylla          bool
		version         string
		root, ks, table []string
	}{
		{false, "5.0.9", []string{"ALTER", "AUTHORIZE", "CREATE", "DROP", "MODIFY", "SELECT", "SELECT_MASKED", "UNMASK"}, []string{"ALTER", "AUTHORIZE", "CREATE", "DROP", "MODIFY", "SELECT", "SELECT_MASKED", "UNMASK"}, []string{"ALTER", "AUTHORIZE", "DROP", "MODIFY", "SELECT", "SELECT_MASKED", "UNMASK"}},
		{true, "2026.1.15", []string{"ALTER", "AUTHORIZE", "CREATE", "DROP", "MODIFY", "SELECT"}, []string{"ALTER", "AUTHORIZE", "CREATE", "DROP", "MODIFY", "SELECT"}, []string{"ALTER", "AUTHORIZE", "DROP", "MODIFY", "SELECT"}},
	} {
		for kind, want := range map[string][]string{AllKeyspaces: tc.root, Keyspace: tc.ks, Table: tc.table} {
			have, err := nativePermissions(Target{Kind: kind}, tc.scylla, tc.version)
			if err != nil || !slices.Equal(want, have) {
				t.Fatalf("%s %s: %v, %v", tc.version, kind, have, err)
			}
		}
	}
	for _, version := range []string{"", "5.0.99", "2026.1.150", "2026.2.0"} {
		if _, err := nativePermissions(Target{Kind: Table}, true, version); err == nil {
			t.Fatalf("accepted version %q", version)
		}
	}
}
