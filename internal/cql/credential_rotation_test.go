package cql

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestPasswordRotationRequiresNegotiatedCredentialRejection(t *testing.T) {
	authenticate := authenticationFrame(3, cqlString("org.apache.cassandra.auth.PasswordAuthenticator"))
	for _, tc := range []struct {
		name   string
		prefix []byte
		code   uint32
		flags  byte
		want   bool
	}{
		{"bad credentials", authenticate, 0x0100, 0, true},
		{"unauthorized query", authenticate, 0x2100, 0, false},
		{"server error", authenticate, 0, 0, false},
		{"no negotiated authenticator", nil, 0x0100, 0, false},
		{"other authenticator", authenticationFrame(3, cqlString("unsupported")), 0x0100, 0, false},
		{"unsupported frame flags", authenticate, 0x0100, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := binary.BigEndian.AppendUint32(nil, tc.code)
			body = append(body, cqlString("fixture rejection")...)
			frame := authenticationFrame(0, body)
			frame[1] = tc.flags
			frames := append(bytes.Clone(tc.prefix), frame...)
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			_ = client.SetDeadline(time.Now().Add(time.Second))
			go func() { _, _ = server.Write(frames); _ = server.Close() }()
			var rejected atomic.Bool
			got, err := io.ReadAll(&passwordConnection{Conn: client, rejected: &rejected})
			if err != nil || !bytes.Equal(got, frames) || rejected.Load() != tc.want {
				t.Fatal("credential rotation gate changed frames or accepted the wrong rejection category")
			}
		})
	}
}

func TestOpenRecoversInterruptedRotationForTheSameUser(t *testing.T) {
	next := []byte("fixture-next-credential")
	seen := make(chan []byte, 64)
	cfg, _, original := passwordEndpoint(t, true, func(conn net.Conn) { serveRotationEndpoint(conn, next, seen) })
	cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(cfg.RotationPasswordFile, next, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("explicit rotation did not recover after current credentials were rejected")
	}
	defer client.Close()
	oldSeen, newSeen := false, false
	for len(seen) > 0 {
		token := <-seen
		parts := bytes.Split(token, []byte{0})
		if len(parts) != 3 || !bytes.Equal(parts[1], bytes.Split(original, []byte{0})[1]) {
			t.Fatal("rotation changed the configured username")
		}
		oldSeen = oldSeen || bytes.Equal(token, original)
		newSeen = newSeen || bytes.Equal(parts[2], next)
	}
	if !oldSeen || !newSeen {
		t.Fatal("rotation did not try the current credential before the next credential")
	}
}

func TestRotationRejectsIncompleteCredentialErrorFrames(t *testing.T) {
	valid := authenticationFrame(0, append([]byte{0, 0, 1, 0}, cqlString("fixture rejection")...))
	malformed := authenticationFrame(0, []byte{0, 0, 1, 0})
	frames := [][]byte{malformed, authenticationFrame(0, []byte{0, 0, 1, 0, 0, 5, 'x'})}
	for n := 9; n < len(valid); n++ {
		frames = append(frames, bytes.Clone(valid[:n]))
	}
	for _, frame := range frames {
		client, server := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(time.Second))
		input := append(authenticationFrame(3, cqlString("org.apache.cassandra.auth.PasswordAuthenticator")), frame...)
		go func() { _, _ = server.Write(input); _ = server.Close() }()
		var rejected atomic.Bool
		_, _ = io.ReadAll(&passwordConnection{Conn: client, rejected: &rejected})
		_ = client.Close()
		if rejected.Load() {
			t.Fatal("an incomplete or malformed error frame authorized a credential retry")
		}
	}
}

func TestRotationPinsUsernameAcrossCredentialAttempts(t *testing.T) {
	next := []byte("fixture-next-credential")
	seen := make(chan []byte, 64)
	ready := make(chan struct{})
	var usernamePath string
	cfg, _, original := passwordEndpoint(t, true, func(conn net.Conn) {
		<-ready
		serveRotationEndpoint(conn, next, seen, func() {
			if err := os.WriteFile(usernamePath, []byte("changed-fixture-user"), 0600); err != nil {
				t.Error("could not simulate a username Secret update")
			}
		})
	})
	usernamePath = cfg.UsernameFile
	close(ready)
	cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(cfg.RotationPasswordFile, next, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("credential handover failed")
	}
	defer client.Close()
	for len(seen) > 0 {
		parts := bytes.Split(<-seen, []byte{0})
		if len(parts) != 3 || !bytes.Equal(parts[1], bytes.Split(original, []byte{0})[1]) {
			t.Fatal("rotation retried credentials for a different username")
		}
	}
}

func TestOpenDoesNotReadRotationCredentialWhenCurrentLoginWorks(t *testing.T) {
	var skipped, valid, invalid atomic.Int32
	cfg, _, _ := passwordEndpoint(t, false, func(conn net.Conn) { servePasswordPool(conn, true, &skipped, &valid, &invalid) })
	cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "absent-next")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("working current credentials incorrectly required the rotation file")
	}
	client.Close()
}

func TestOpenRotationDoesNotOverrideTLSOrAuthenticationMode(t *testing.T) {
	for _, scenario := range []string{"untrusted TLS", "network failure", "certificate mode", "same credential file"} {
		t.Run(scenario, func(t *testing.T) {
			cfg, _, _ := passwordEndpoint(t, false)
			cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "absent-next")
			switch scenario {
			case "untrusted TLS":
				cfg.CAFile = unrelatedRotationCA(t)
			case "network failure":
				cfg.Host = "127.0.0.1:1"
			case "certificate mode":
				cfg.AuthMode = AuthenticationCertificate
			case "same credential file":
				cfg.RotationPasswordFile = cfg.PasswordFile
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client, err := Open(ctx, cfg)
			if client != nil {
				client.Close()
			}
			if err == nil {
				t.Fatal("unsafe rotation configuration was accepted")
			}
			if err.Error() == "cannot open password_file" {
				t.Fatal("rotation file was read without a negotiated credential rejection")
			}
		})
	}
}

func unrelatedRotationCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "unrelated-ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serveRotationEndpoint(conn net.Conn, next []byte, seen chan<- []byte, beforeRejection ...func()) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	for {
		var header [9]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[5:])
		if size > 1<<20 {
			return
		}
		request := make([]byte, size)
		if _, err := io.ReadFull(conn, request); err != nil {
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
			opcode = 3
			response = cqlString("org.apache.cassandra.auth.PasswordAuthenticator")
		case 15:
			if len(request) < 4 {
				return
			}
			token := bytes.Clone(request[4:])
			select {
			case seen <- token:
			default:
			}
			parts := bytes.Split(token, []byte{0})
			if len(parts) == 3 && bytes.Equal(parts[2], next) {
				opcode = 16
				response = []byte{0, 0, 0, 0}
			} else {
				if len(beforeRejection) > 0 {
					beforeRejection[0]()
				}
				response = []byte{0, 0, 1, 0}
				response = append(response, cqlString("fixture rejection")...)
			}
		case 7, 9, 10, 13:
			opcode = 8
			response = poolHostRow()
		case 11:
			opcode = 2
		default:
			return
		}
		header[0] = 0x84
		header[1] = 0
		header[4] = opcode
		binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
		if _, err := conn.Write(append(header[:], response...)); err != nil {
			return
		}
		if opcode == 0 {
			return
		}
	}
}
