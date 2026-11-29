package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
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

func credentialDiagnosticEndpoint(t *testing.T) (cql.Config, []byte, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	certificate := httptest.NewTLSServer(nil)
	identity, ca := certificate.TLS.Certificates[0], certificate.Certificate()
	certificate.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}})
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
			go serveCredentialDiagnostic(connection, token, authentications, failures)
		}
	}()
	return cql.Config{Host: listener.Addr().String(), AuthMode: cql.AuthenticationPassword, CAFile: write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), UsernameFile: write("username", username), PasswordFile: write("password", password)}, token, authentications, failures
}

func serveCredentialDiagnostic(connection net.Conn, expected []byte, authentications, failures *atomic.Int32) {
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
			opcode = 3
			response = diagnosticCQLString("org.apache.cassandra.auth.PasswordAuthenticator")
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
			if strings.HasPrefix(query, "CREATE ROLE ") || strings.HasPrefix(query, "DROP ROLE ") || strings.Contains(query, ".roles WHERE role") {
				failures.Add(1)
				response = []byte{0, 0, 0x22, 0}
				response = append(response, diagnosticCQLString(diagnosticFailureMarker+" "+strconv.Quote(diagnosticFailureMarker)+" "+base64.StdEncoding.EncodeToString([]byte(diagnosticFailureMarker)))...)
			} else {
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
