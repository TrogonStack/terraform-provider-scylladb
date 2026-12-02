package cql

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
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenUsesPasswordAuthenticationOverVerifiedTLS(t *testing.T) {
	for _, withCertificate := range []bool{false, true} {
		name := "server TLS"
		if withCertificate {
			name = "mutual TLS"
		}
		t.Run(name, func(t *testing.T) {
			cfg, received, expected := passwordEndpoint(t, withCertificate)
			var logs bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(old) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, err := Open(ctx, cfg)
			if client != nil {
				client.Close()
			}
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("expected a bounded authentication rejection from the test endpoint")
			}
			select {
			case token := <-received:
				if !bytes.Equal(token, expected) {
					t.Fatal("CQL SASL token did not preserve the credential file contents")
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("password mode did not negotiate CQL password authentication")
			}
			if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(expected)) || bytes.Contains(logs.Bytes(), []byte(base64.StdEncoding.EncodeToString(expected))) {
				t.Fatal("authentication failure exposed an encoded SASL token")
			}
			for _, value := range bytes.Split(expected, []byte{0}) {
				if len(value) > 0 && (strings.Contains(err.Error(), string(value)) || bytes.Contains(logs.Bytes(), value) || strings.Contains(err.Error(), strconv.Quote(string(value))) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(value))) {
					t.Fatal("authentication failure exposed credential material")
				}
			}
		})
	}
}

func passwordEndpoint(t *testing.T, withCertificate bool, handlers ...func(net.Conn)) (Config, <-chan []byte, []byte) {
	t.Helper()
	certificate := httptest.NewTLSServer(nil)
	identity := certificate.TLS.Certificates[0]
	ca := certificate.Certificate()
	certificate.Close()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}}
	if withCertificate {
		tlsConfig.ClientAuth = tls.RequireAnyClientCert
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	dir := t.TempDir()
	write := func(name string, contents []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	credential := func() []byte {
		t.Helper()
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		return []byte(hex.EncodeToString(raw))
	}
	username, password := credential(), append(credential(), '\n')
	cfg := Config{Host: listener.Addr().String(), CAFile: write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), AuthMode: AuthenticationPassword,
		UsernameFile: write("username", username), PasswordFile: write("password", password)}
	if withCertificate {
		privateKey, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg.CertFile = write("client.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
		cfg.KeyFile = write("client.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}))
	}
	expected := append(append(append([]byte{0}, username...), 0), password...)
	received := make(chan []byte, 16)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			if len(handlers) > 0 {
				go handlers[0](connection)
			} else {
				go rejectPassword(connection, received)
			}
		}
	}()
	return cfg, received, expected
}

func rejectPassword(connection net.Conn, received chan<- []byte) {
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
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
		opcode := byte(0)
		var response []byte
		switch header[4] {
		case 5:
			opcode = 6
			response = []byte{0, 1}
			response = append(response, cqlString("CQL_VERSION")...)
			response = append(response, 0, 1)
			response = append(response, cqlString("3.0.0")...)
		case 1:
			opcode = 3
			response = cqlString("org.apache.cassandra.auth.PasswordAuthenticator")
		case 15:
			if len(request) < 4 {
				return
			}
			token := request[4:]
			select {
			case received <- token:
			default:
			}
			response = []byte{0, 0, 1, 0}
			response = append(response, cqlString("Authentication rejected "+strings.ReplaceAll(string(token), "\x00", " ")+" "+strconv.Quote(string(token))+" "+base64.StdEncoding.EncodeToString(token))...)
		default:
			return
		}
		header[0] = 0x84
		header[1] = 0
		header[4] = opcode
		binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
		if _, err := connection.Write(append(header, response...)); err != nil {
			return
		}
		if opcode == 0 {
			return
		}
	}
}

func cqlString(value string) []byte {
	encoded := make([]byte, 2+len(value))
	binary.BigEndian.PutUint16(encoded, uint16(len(value)))
	copy(encoded[2:], value)
	return encoded
}

func TestOpenRejectsInvalidCredentialFilesBeforeConnecting(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contents []byte
	}{
		{"empty", nil}, {"NUL", []byte{'a', 0, 'b'}}, {"non UTF-8", []byte{255}}, {"oversized", bytes.Repeat([]byte{'a'}, 64*1024+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			username, password := filepath.Join(dir, "username"), filepath.Join(dir, "password")
			if err := os.WriteFile(username, []byte("fixture-user"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(password, tc.contents, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Open(t.Context(), Config{Host: "127.0.0.1:1", CAFile: "/fixture/ca.crt", AuthMode: AuthenticationPassword, UsernameFile: username, PasswordFile: password})
			if err == nil || !strings.Contains(err.Error(), "password_file") {
				t.Fatal("invalid credential file did not fail closed before connection setup")
			}
		})
	}
}

func TestOpenPreservesCredentialSymlinkParentSemantics(t *testing.T) {
	cfg, received, expected := passwordEndpoint(t, false)
	root := t.TempDir()
	for _, dir := range []string{"mount", "rotated/current"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "rotated/current"), filepath.Join(root, "mount/current")); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(cfg.UsernameFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rotated/username"), original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.UsernameFile = filepath.Join(root, "mount/current") + "/../username"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, _ := Open(ctx, cfg)
	if client != nil {
		client.Close()
	}
	select {
	case token := <-received:
		if !bytes.Equal(token, expected) {
			t.Fatal("credential path selected a different identity")
		}
	default:
		t.Fatal("configured symlink/parent credential path was not opened")
	}
}

func TestOpenRequiresPasswordOnEveryPoolConnection(t *testing.T) {
	var connections, skipped, validQueries, invalidQueries atomic.Int32
	cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
		negotiated := connections.Add(1)%2 == 1
		servePasswordPool(connection, negotiated, &skipped, &validQueries, &invalidQueries)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("valid password connections must remain usable: %v", err)
	}
	defer client.Close()
	for range 30 {
		if err := client.CreateRole(ctx, Role{Name: "fixture", Login: true}); err != nil {
			t.Fatalf("authenticated connection could not serve queries: %v", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for skipped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if skipped.Load() == 0 {
		t.Fatal("test did not exercise a READY-only pool connection")
	}
	if invalidQueries.Load() != 0 {
		t.Fatal("connection served a query without password negotiation")
	}
	if validQueries.Load() == 0 {
		t.Fatal("authenticated connections did not serve any queries")
	}
}

func servePasswordPool(connection net.Conn, negotiated bool, skipped, validQueries, invalidQueries *atomic.Int32, queryErrors ...func([]byte) []byte) {
	var hook func(byte, []byte, []byte) (byte, []byte)
	if len(queryErrors) > 0 {
		hook = func(_ byte, _ []byte, token []byte) (byte, []byte) { return 0, queryErrors[0](token) }
	}
	servePasswordPoolResponses(connection, negotiated, skipped, validQueries, invalidQueries, hook)
}

func servePasswordPoolResponses(connection net.Conn, negotiated bool, skipped, validQueries, invalidQueries *atomic.Int32, hook func(byte, []byte, []byte) (byte, []byte)) {
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(8 * time.Second))
	var credentialToken []byte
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
		var response []byte
		var opcode byte
		switch header[4] {
		case 5:
			opcode = 6
			response = []byte{0, 1}
			response = append(response, cqlString("CQL_VERSION")...)
			response = append(response, 0, 1)
			response = append(response, cqlString("3.0.0")...)
		case 1:
			opcode = 2
			if negotiated {
				opcode = 3
				response = cqlString("org.apache.cassandra.auth.PasswordAuthenticator")
			} else {
				skipped.Add(1)
			}
		case 15:
			credentialToken = append([]byte{}, request[4:]...)
			opcode = 16
			response = []byte{0, 0, 0, 0}
		case 7, 9, 10, 13:
			if negotiated {
				validQueries.Add(1)
			} else {
				invalidQueries.Add(1)
			}
			opcode = 8
			response = poolHostRow()
			if hook != nil {
				if customOpcode, custom := hook(header[4], request, credentialToken); custom != nil {
					opcode = customOpcode
					response = custom
				}
			}
		case 11:
			opcode = 2
		default:
			return
		}
		header[0] = 0x84
		header[1] = 0
		header[4] = opcode
		binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
		if _, err := connection.Write(append(header, response...)); err != nil {
			return
		}
	}
}

func poolHostRow() []byte {
	// A minimal system.local row lets the real driver create its control and pool connections.
	response := []byte{0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3}
	response = append(response, cqlString("system")...)
	response = append(response, cqlString("local")...)
	for _, column := range []struct {
		name string
		kind byte
	}{{"host_id", 12}, {"rack", 10}, {"release_version", 10}} {
		response = append(response, cqlString(column.name)...)
		response = append(response, 0, column.kind)
	}
	response = append(response, 0, 0, 0, 1)
	for _, value := range [][]byte{make([]byte, 16), []byte("fixture"), []byte("5.0.9")} {
		response = binary.BigEndian.AppendUint32(response, uint32(len(value)))
		response = append(response, value...)
	}
	return response
}

func TestOpenCertificateModeStillAcceptsReady(t *testing.T) {
	var skipped, validQueries, invalidQueries atomic.Int32
	cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
		servePasswordPool(connection, false, &skipped, &validQueries, &invalidQueries)
	})
	cfg.AuthMode = AuthenticationCertificate
	cfg.UsernameFile, cfg.PasswordFile = "", ""
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("certificate authentication rejected READY: %v", err)
	}
	defer client.Close()
	if err := client.CreateRole(ctx, Role{Name: "fixture"}); err != nil {
		t.Fatal(err)
	}
	if skipped.Load() == 0 || invalidQueries.Load() == 0 {
		t.Fatal("certificate endpoint did not serve queries after READY")
	}
}

func TestPasswordQueryFailuresDoNotExposeCredentials(t *testing.T) {
	var failQueries atomic.Bool
	var skipped, validQueries, invalidQueries atomic.Int32
	cfg, _, expected := passwordEndpoint(t, true, func(connection net.Conn) {
		servePasswordPool(connection, true, &skipped, &validQueries, &invalidQueries, func(token []byte) []byte {
			if !failQueries.Load() {
				return nil
			}
			message := "User " + strings.ReplaceAll(string(token), "\x00", " ") + " denied " + strconv.Quote(string(token)) + " " + base64.StdEncoding.EncodeToString(token)
			return append([]byte{0, 0, 0x21, 0}, cqlString(message)...)
		})
	})
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(old) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("test endpoint did not complete password authentication")
	}
	defer client.Close()
	failQueries.Store(true)
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"Exec", func() error { return client.CreateRole(ctx, Role{Name: "fixture"}) }},
		{"Scan", func() error { _, _, err := client.GetRole(ctx, "fixture"); return err }},
		{"Iter Close", func() error { _, err := client.GetBindings(ctx, Target{Kind: AllKeyspaces}); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatal("endpoint did not return the injected request failure")
			}
			assertNoCredentialMaterial(t, err.Error(), expected)
			assertNoCredentialMaterial(t, logs.String(), expected)
			if !strings.Contains(err.Error(), "0x2100") || !strings.Contains(err.Error(), "database denied authorization") || errors.Unwrap(err) != nil {
				t.Fatal("safe request failure lost its category/code or retained an opaque cause")
			}
		})
	}
	canceled, done := context.WithCancel(t.Context())
	done()
	if err := client.CreateRole(canceled, Role{Name: "fixture"}); !errors.Is(err, context.Canceled) {
		t.Fatal("query failure lost context cancellation semantics")
	}
	expired, done := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer done()
	if err := client.CreateRole(expired, Role{Name: "fixture"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("query failure lost deadline semantics")
	}
	if err := client.CreateRole(ctx, Role{}); err == nil || !strings.Contains(err.Error(), "nonempty UTF-8") {
		t.Fatal("local role validation was replaced with a database error")
	}
}

func assertNoCredentialMaterial(t *testing.T, text string, token []byte) {
	t.Helper()
	for _, value := range append(bytes.Split(token, []byte{0}), token) {
		if len(value) == 0 {
			continue
		}
		for _, encoded := range []string{string(value), strconv.Quote(string(value)), base64.StdEncoding.EncodeToString(value)} {
			if strings.Contains(text, encoded) {
				t.Fatal("request diagnostic or log exposed credential material")
			}
		}
	}
}

func TestCertificateQueryErrorsRedactServerDetails(t *testing.T) {
	const marker = "non-secret-certificate-request-marker"
	var failQueries atomic.Bool
	var skipped, validQueries, invalidQueries atomic.Int32
	cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
		servePasswordPool(connection, false, &skipped, &validQueries, &invalidQueries, func([]byte) []byte {
			if !failQueries.Load() {
				return nil
			}
			return append([]byte{0, 0, 0x21, 0}, cqlString(marker)...)
		})
	})
	cfg.AuthMode = AuthenticationCertificate
	cfg.UsernameFile, cfg.PasswordFile = "", ""
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("test certificate endpoint did not establish a CQL session")
	}
	defer client.Close()
	failQueries.Store(true)
	for _, operation := range []func() error{
		func() error { return client.CreateRole(ctx, Role{Name: "fixture"}) },
		func() error { _, _, err := client.GetRole(ctx, "fixture"); return err },
		func() error { _, err := client.GetBindings(ctx, Target{Kind: AllKeyspaces}); return err },
	} {
		err := operation()
		if err == nil || strings.Contains(err.Error(), marker) || errors.Unwrap(err) != nil {
			t.Fatal("certificate query diagnostic exposed opaque server text or cause")
		}
		if !strings.Contains(err.Error(), "0x2100") || !strings.Contains(err.Error(), "database denied authorization") {
			t.Fatal("certificate query diagnostic lost its safe category or CQL code")
		}
	}
}

func TestCertificateConnectionErrorsRedactServerDetails(t *testing.T) {
	const marker = "untrusted-startup-diagnostic-marker"
	cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
		defer func() { _ = connection.Close() }()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		for {
			var header [9]byte
			if _, err := io.ReadFull(connection, header[:]); err != nil {
				return
			}
			size := binary.BigEndian.Uint32(header[5:])
			if size > 1<<20 {
				return
			}
			if _, err := io.CopyN(io.Discard, connection, int64(size)); err != nil {
				return
			}
			var response []byte
			switch header[4] {
			case 5:
				header[4] = 6
				response = append([]byte{0, 1}, cqlString("CQL_VERSION")...)
				response = append(response, 0, 1)
				response = append(response, cqlString("3.0.0")...)
			case 1:
				header[4] = 0
				response = append([]byte{0, 0, 1, 0}, cqlString(marker)...)
			default:
				return
			}
			header[0], header[1] = 0x84, 0
			binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
			if _, err := connection.Write(append(header[:], response...)); err != nil {
				return
			}
		}
	})
	cfg.AuthMode = AuthenticationCertificate
	cfg.UsernameFile, cfg.PasswordFile = "", ""
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if client != nil {
		client.Close()
	}
	if err == nil || strings.Contains(err.Error(), marker) || errors.Unwrap(err) != nil {
		t.Fatal("certificate connection error exposed opaque startup details")
	}
}
