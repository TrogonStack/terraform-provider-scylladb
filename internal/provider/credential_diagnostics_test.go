package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrogonStack/terraform-provider-scylladb/internal/cql"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const diagnosticFailureMarker = "non-secret-server-diagnostic-marker"

func TestRoleDiagnosticsExcludeServerTextAfterPasswordAuthentication(t *testing.T) {
	cfg, token, authentications, failures := credentialDiagnosticEndpoint(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, err := cql.Open(ctx, cfg)
	if err != nil {
		t.Fatal("test endpoint did not establish an authenticated CQL session")
	}
	defer client.Close()
	if authentications.Load() == 0 {
		t.Fatal("test endpoint did not complete SASL authentication")
	}
	for _, operation := range []string{"create", "read", "delete"} {
		t.Run(operation, func(t *testing.T) {
			r := NewRoleResource().(*roleResource)
			var configured resource.ConfigureResponse
			r.Configure(ctx, resource.ConfigureRequest{ProviderData: client}, &configured)
			if configured.Diagnostics.HasError() {
				t.Fatal("resource could not accept the authenticated CQL client")
			}
			state := emptyResourceState(t, r)
			model := roleState{ID: types.StringValue("fixture_role"), Role: types.StringValue("fixture_role"), CanLogin: types.BoolValue(true), IsSuperuser: types.BoolValue(false), MemberOf: types.ListNull(types.StringType)}
			if state.Set(ctx, &model).HasError() {
				t.Fatal("could not prepare resource state")
			}
			before := failures.Load()
			var diagnostics diag.Diagnostics
			switch operation {
			case "create":
				plan := tfsdk.Plan{Schema: state.Schema}
				if plan.Set(ctx, &model).HasError() {
					t.Fatal("could not prepare resource plan")
				}
				response := resource.CreateResponse{State: state}
				r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
				diagnostics = response.Diagnostics
			case "read":
				response := resource.ReadResponse{State: state}
				r.Read(ctx, resource.ReadRequest{State: state}, &response)
				diagnostics = response.Diagnostics
			case "delete":
				response := resource.DeleteResponse{State: state}
				r.Delete(ctx, resource.DeleteRequest{State: state}, &response)
				diagnostics = response.Diagnostics
			}
			if failures.Load() <= before || !diagnostics.HasError() {
				t.Fatal("resource did not report the post-authentication server failure")
			}
			var rendered strings.Builder
			for _, diagnostic := range diagnostics {
				rendered.WriteString(diagnostic.Summary())
				rendered.WriteString(diagnostic.Detail())
			}
			values := append([][]byte{[]byte(diagnosticFailureMarker), token}, bytes.Split(token, []byte{0})...)
			for _, value := range values {
				if len(value) == 0 {
					continue
				}
				for _, representation := range []string{string(value), strconv.Quote(string(value)), base64.StdEncoding.EncodeToString(value)} {
					if strings.Contains(rendered.String(), representation) {
						t.Fatal("Terraform resource diagnostic exposed untrusted server text or authentication material")
					}
				}
			}
		})
	}
}

func credentialDiagnosticEndpoint(t *testing.T, modes ...cql.AuthenticationMode) (cql.Config, []byte, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	return credentialDiagnosticFixture(t, nil, modes...)
}

type credentialReadFailure struct {
	password string
	writes   atomic.Int32
}

func credentialDiagnosticFixture(t *testing.T, readFailure *credentialReadFailure, modes ...cql.AuthenticationMode) (cql.Config, []byte, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	certificate := httptest.NewTLSServer(nil)
	identity, ca := certificate.TLS.Certificates[0], certificate.Certificate()
	certificate.Close()
	mode := cql.AuthenticationPassword
	if len(modes) > 0 {
		mode = modes[0]
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}}
	if mode == cql.AuthenticationCertificate {
		tlsConfig.ClientAuth = tls.RequireAnyClientCert
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal("could not create the test TLS endpoint")
	}
	t.Cleanup(func() { _ = listener.Close() })
	dir := t.TempDir()
	write := func(name string, contents []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if os.WriteFile(path, contents, 0600) != nil {
			t.Fatal("could not create private test connection files")
		}
		return path
	}
	credential := func() []byte {
		t.Helper()
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal("could not generate test credentials")
		}
		return []byte(hex.EncodeToString(raw))
	}
	username, password := credential(), append(credential(), '\n')
	token := append(append(append([]byte{0}, username...), 0), password...)
	authentications, failures := &atomic.Int32{}, &atomic.Int32{}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveCredentialDiagnostic(connection, token, authentications, failures, mode, readFailure)
		}
	}()
	cfg := cql.Config{Host: listener.Addr().String(), AuthMode: mode, CAFile: write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))}
	if mode == cql.AuthenticationCertificate {
		key, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
		if err != nil {
			t.Fatal("could not marshal fixture TLS identity")
		}
		cfg.CertFile = write("client.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
		cfg.KeyFile = write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	} else {
		cfg.UsernameFile, cfg.PasswordFile = write("username", username), write("password", password)
	}
	return cfg, token, authentications, failures
}

func serveCredentialDiagnostic(connection net.Conn, expected []byte, authentications, failures *atomic.Int32, mode cql.AuthenticationMode, readFailure *credentialReadFailure) {
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	authenticated := false
	for {
		header := make([]byte, 9)
		if _, err := io.ReadFull(connection, header); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[5:])
		if size > 1<<20 {
			return
		}
		request := make([]byte, size)
		if _, err := io.ReadFull(connection, request); err != nil {
			return
		}
		var opcode byte
		var response []byte
		switch header[4] {
		case 5:
			opcode = 6
			response = []byte{0, 1}
			response = append(response, diagnosticCQLString("CQL_VERSION")...)
			response = append(response, 0, 1)
			response = append(response, diagnosticCQLString("3.0.0")...)
		case 1:
			if mode == cql.AuthenticationCertificate {
				authenticated = true
				authentications.Add(1)
				opcode = 2
			} else {
				opcode = 3
				response = diagnosticCQLString("org.apache.cassandra.auth.PasswordAuthenticator")
			}
		case 15:
			if len(request) < 4 || !bytes.Equal(request[4:], expected) {
				return
			}
			authenticated = true
			authentications.Add(1)
			opcode = 16
			response = []byte{0, 0, 0, 0}
		case 7, 9:
			if !authenticated || len(request) < 4 {
				return
			}
			length := int(binary.BigEndian.Uint32(request))
			if length > len(request)-4 {
				return
			}
			query := string(request[4 : 4+length])
			roleWrite := strings.HasPrefix(query, "CREATE ROLE ") || strings.HasPrefix(query, "ALTER ROLE ")
			switch {
			case readFailure != nil && roleWrite:
				readFailure.writes.Add(1)
				opcode = 8
				response = []byte{0, 0, 0, 1}
			case roleWrite || strings.HasPrefix(query, "DROP ROLE ") || strings.Contains(query, ".roles WHERE role"):
				failures.Add(1)
				response = []byte{0, 0, 0x22, 0}
				message := diagnosticFailureMarker + " " + strconv.Quote(diagnosticFailureMarker) + " " + base64.StdEncoding.EncodeToString([]byte(diagnosticFailureMarker))
				if index := strings.Index(query, "PASSWORD = '"); index >= 0 {
					password := strings.ReplaceAll(strings.TrimSuffix(query[index+len("PASSWORD = '"):], "'"), "''", "'")
					message += " " + password + " " + strconv.Quote(password) + " " + base64.StdEncoding.EncodeToString([]byte(password))
				}
				if readFailure != nil {
					message += " " + readFailure.password + " " + strconv.Quote(readFailure.password) + " " + base64.StdEncoding.EncodeToString([]byte(readFailure.password))
				}
				response = append(response, diagnosticCQLString(message)...)
			default:
				opcode = 8
				response = diagnosticHostRow()
			}
		case 11:
			opcode = 2
		default:
			return
		}
		header[0], header[1], header[4] = 0x84, 0, opcode
		binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
		if _, err := connection.Write(append(header, response...)); err != nil {
			return
		}
	}
}

func diagnosticCQLString(value string) []byte {
	encoded := make([]byte, 2+len(value))
	binary.BigEndian.PutUint16(encoded, uint16(len(value)))
	copy(encoded[2:], value)
	return encoded
}

func diagnosticHostRow() []byte {
	response := []byte{0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3}
	response = append(response, diagnosticCQLString("system")...)
	response = append(response, diagnosticCQLString("local")...)
	for _, column := range []struct {
		name string
		kind byte
	}{{"host_id", 12}, {"rack", 10}, {"release_version", 10}} {
		response = append(response, diagnosticCQLString(column.name)...)
		response = append(response, 0, column.kind)
	}
	response = append(response, 0, 0, 0, 1)
	for _, value := range [][]byte{make([]byte, 16), []byte("fixture"), []byte("5.0.9")} {
		response = binary.BigEndian.AppendUint32(response, uint32(len(value)))
		response = append(response, value...)
	}
	return response
}

func TestManagedRolePasswordDiagnosticsAreProtectedInEveryAuthenticationMode(t *testing.T) {
	for _, mode := range []cql.AuthenticationMode{cql.AuthenticationCertificate, cql.AuthenticationPassword} {
		t.Run(string(mode), func(t *testing.T) {
			cfg, _, authentications, failures := credentialDiagnosticEndpoint(t, mode)
			client, err := cql.Open(t.Context(), cfg)
			if err != nil {
				t.Fatal("fixture did not establish the selected authentication mode")
			}
			defer client.Close()
			password := "managed'fixture-value"
			r := NewRoleResource().(*roleResource)
			r.client = client
			state := emptyResourceState(t, r)
			plan := tfsdk.Plan{Schema: state.Schema}
			model := roleState{Role: types.StringValue("fixture_role"), CanLogin: types.BoolValue(true), IsSuperuser: types.BoolValue(false), MemberOf: types.ListUnknown(types.StringType), Password: types.StringValue(password)}
			requireDiags(t, plan.Set(t.Context(), model))
			response := resource.CreateResponse{State: state}
			r.Create(t.Context(), resource.CreateRequest{Plan: plan}, &response)
			if !response.Diagnostics.HasError() || authentications.Load() == 0 || failures.Load() == 0 {
				t.Fatal("fixture did not reject a role-password statement after authentication")
			}
			for _, diagnostic := range response.Diagnostics {
				for _, value := range []string{password, strconv.Quote(password), base64.StdEncoding.EncodeToString([]byte(password)), diagnosticFailureMarker, "CREATE ROLE"} {
					if strings.Contains(diagnostic.Summary()+diagnostic.Detail(), value) {
						t.Fatal("Terraform diagnostic exposed a managed password or opaque server text")
					}
				}
			}
		})
	}
}

func TestManagedRolePasswordReadFailuresAreProtectedInEveryAuthenticationMode(t *testing.T) {
	for _, mode := range []cql.AuthenticationMode{cql.AuthenticationCertificate, cql.AuthenticationPassword} {
		for _, scenario := range []string{"post-create refresh", "update pre-read", "existing role read"} {
			t.Run(string(mode)+"/"+scenario, func(t *testing.T) {
				password := "managed'read-failure-fixture"
				failure := &credentialReadFailure{password: password}
				cfg, _, authentications, failures := credentialDiagnosticFixture(t, failure, mode)
				client, err := cql.Open(t.Context(), cfg)
				if err != nil {
					t.Fatal("fixture did not establish the selected authentication mode")
				}
				defer client.Close()
				r := NewRoleResource().(*roleResource)
				r.client = client
				state := emptyResourceState(t, r)
				model := roleState{ID: types.StringValue("fixture_role"), Role: types.StringValue("fixture_role"), CanLogin: types.BoolValue(true), IsSuperuser: types.BoolValue(false), MemberOf: types.ListNull(types.StringType), Password: types.StringValue("previous-fixture-value")}
				requireDiags(t, state.Set(t.Context(), model))
				plan := tfsdk.Plan{Schema: state.Schema}
				model.Password = types.StringValue(password)
				requireDiags(t, plan.Set(t.Context(), model))
				var diagnostics diag.Diagnostics
				switch scenario {
				case "post-create refresh":
					response := resource.CreateResponse{State: state}
					initializePrivate(&response)
					r.Create(t.Context(), resource.CreateRequest{Plan: plan}, &response)
					diagnostics = response.Diagnostics
					if failure.writes.Load() != 1 {
						t.Fatal("fixture did not accept the password write before failing refresh")
					}
				case "update pre-read":
					response := resource.UpdateResponse{State: state}
					initializePrivate(&response)
					r.Update(t.Context(), resource.UpdateRequest{State: state, Plan: plan}, &response)
					diagnostics = response.Diagnostics
					if failure.writes.Load() != 0 {
						t.Fatal("fixture did not fail the pre-update read")
					}
				case "existing role read":
					response := resource.ReadResponse{State: state}
					r.Read(t.Context(), resource.ReadRequest{State: state}, &response)
					diagnostics = response.Diagnostics
				}
				if !diagnostics.HasError() || authentications.Load() == 0 || failures.Load() == 0 {
					t.Fatal("fixture did not inject an authenticated role-read failure")
				}
				for _, diagnostic := range diagnostics {
					for _, value := range []string{password, strconv.Quote(password), base64.StdEncoding.EncodeToString([]byte(password)), diagnosticFailureMarker} {
						if strings.Contains(diagnostic.Summary()+diagnostic.Detail(), value) {
							t.Fatal("role-read diagnostic exposed managed password material or opaque server text")
						}
					}
				}
			})
		}
	}
}
