package cql

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestActiveIdentityChangesRequireRecoverableCredentials(t *testing.T) {
	next := "fixture-next-password"
	path := filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(path, []byte(next), 0600); err != nil {
		t.Fatal(err)
	}
	client := &Client{authenticatedRole: "fixture_admin", connection: Config{RotationPasswordFile: path}}
	role := Role{Name: "fixture_admin", Login: true, Password: &next}
	if err := client.validateRoleCredentials(role); err != nil {
		t.Fatal("matching explicit handover was rejected")
	}
	role.Login = false
	if err := client.validateRoleCredentials(role); err == nil {
		t.Fatal("active provider login could be disabled")
	}
	role.Login = true
	other := "fixture-unrelated-password"
	role.Password = &other
	if err := client.validateRoleCredentials(role); err == nil {
		t.Fatal("password could rotate without a matching recovery credential")
	}
	client.connection.RotationPasswordFile = ""
	if err := client.validateRoleCredentials(role); err == nil {
		t.Fatal("active identity could rotate without explicit recovery")
	}
	role.Name = "application_role"
	if err := client.validateRoleCredentials(role); err != nil {
		t.Fatal("unrelated role password incorrectly required provider recovery credentials")
	}
	if err := client.validateRoleDeletion("fixture_admin"); err == nil {
		t.Fatal("active provider identity could be deleted")
	}
	if err := client.validateRoleDeletion("application_role"); err != nil {
		t.Fatal("unrelated identity deletion was blocked")
	}
}

type cachedCredentialEndpoint struct {
	current      []byte
	desired      []byte
	rotated      atomic.Bool
	readyAfter   atomic.Int64
	rejections   atomic.Int32
	wrongAttempt atomic.Bool
	failureCode  uint32
	original     sync.Map
	newLogins    atomic.Int32
}

func TestManagementPasswordRotationReconnectsTheOriginalSession(t *testing.T) {
	client, role, fixture := managementCacheFixture(t, 0x0100)
	original := client.session
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := client.UpdateRole(ctx, role); err != nil {
		t.Fatal("fixture did not complete management credential verification")
	}
	if client.session != original {
		t.Fatal("credential rotation replaced the original pooled session")
	}
	verifiedLogins := fixture.newLogins.Load()
	closed := 0
	fixture.original.Range(func(key, _ any) bool {
		connection, ok := key.(net.Conn)
		if !ok {
			t.Fatal("fixture recorded an invalid connection")
		}
		_ = connection.Close()
		closed++
		return true
	})
	if closed == 0 {
		t.Fatal("fixture did not close any original authenticated connections")
	}
	for ctx.Err() == nil {
		request, done := context.WithTimeout(ctx, 300*time.Millisecond)
		_, found, err := client.GetRole(request, role.Name)
		done()
		if err == nil && found && fixture.newLogins.Load() > verifiedLogins {
			if client.session != original {
				t.Fatal("reconnection changed the original pooled session")
			}
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatal("original client did not reconnect and read with the verified management credential")
}

func TestManagementPasswordVerificationWaitsForCredentialCache(t *testing.T) {
	client, role, fixture := managementCacheFixture(t, 0x0100)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := client.UpdateRole(ctx, role)
	if fixture.rejections.Load() == 0 {
		t.Fatal("fixture did not reject fresh logins while its credential cache was stale")
	}
	if err != nil {
		t.Fatal("successful management password write failed verification before credential-cache propagation")
	}
	if fixture.wrongAttempt.Load() {
		t.Fatal("verification changed the pinned identity or desired password between attempts")
	}
}

func TestManagementPasswordVerificationStopsForOtherErrorsAndCallerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		code uint32
	}{{"other CQL rejection", 0x2100}, {"network failure", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			client, role, fixture := managementCacheFixture(t, tc.code)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := client.UpdateRole(ctx, role); err == nil || errors.Unwrap(err) != nil {
				t.Fatal("non-credential verification failure was accepted or exposed an opaque cause")
			}
			if fixture.rejections.Load() != 1 {
				t.Fatal("verification retried a non-credential failure")
			}
		})
	}
	t.Run("untrusted TLS", func(t *testing.T) {
		client, role, fixture := managementCacheFixture(t, 0x0100)
		client.connection.CAFile = unrelatedRotationCA(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := client.UpdateRole(ctx, role); err == nil || errors.Unwrap(err) != nil {
			t.Fatal("fresh credential verification ignored TLS trust or exposed an opaque cause")
		}
		if fixture.rejections.Load() != 0 || ctx.Err() != nil {
			t.Fatal("TLS failure reached password authentication or exhausted a verification retry deadline")
		}
	})
	t.Run("caller deadline", func(t *testing.T) {
		client, role, fixture := managementCacheFixture(t, 0x0100)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		if err := client.UpdateRole(ctx, role); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("verification did not preserve the caller's deadline while awaiting credential-cache propagation")
		}
		if fixture.rejections.Load() == 0 {
			t.Fatal("fixture did not exercise the credential-cache wait")
		}
	})
}

func managementCacheFixture(t *testing.T, failureCode uint32) (*Client, Role, *cachedCredentialEndpoint) {
	t.Helper()
	ready := make(chan struct{})
	var fixture *cachedCredentialEndpoint
	cfg, _, current := passwordEndpoint(t, true, func(connection net.Conn) {
		<-ready
		fixture.serve(connection)
	})
	password := "fixture-cache-next-password"
	fixture = &cachedCredentialEndpoint{current: current, desired: []byte(password), failureCode: failureCode}
	close(ready)
	cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(cfg.RotationPasswordFile, []byte(password), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal("fixture did not establish the initial management session")
	}
	t.Cleanup(client.Close)
	role := Role{Name: client.authenticatedRole, Login: true, Password: &password}
	return client, role, fixture
}

func (f *cachedCredentialEndpoint) serve(connection net.Conn) {
	defer func() { _ = connection.Close() }()
	defer f.original.Delete(connection)
	_ = connection.SetDeadline(time.Now().Add(8 * time.Second))
	for {
		var header [9]byte
		if _, err := io.ReadFull(connection, header[:]); err != nil {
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
			response = append([]byte{0, 1}, cqlString("CQL_VERSION")...)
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
			accepted := bytes.Equal(token, f.current)
			if f.rotated.Load() {
				parts := bytes.Split(token, []byte{0})
				current := bytes.Split(f.current, []byte{0})
				pinned := len(parts) == 3 && bytes.Equal(parts[1], current[1]) && bytes.Equal(parts[2], f.desired)
				if !pinned && !bytes.Equal(token, f.current) {
					f.wrongAttempt.Store(true)
				}
				accepted = pinned && f.failureCode == 0x0100 && time.Now().UnixNano() >= f.readyAfter.Load()
				if pinned && !accepted {
					f.rejections.Add(1)
				}
			}
			if accepted {
				if f.rotated.Load() {
					f.newLogins.Add(1)
				} else {
					f.original.Store(connection, struct{}{})
				}
				opcode, response = 16, []byte{0, 0, 0, 0}
			} else {
				if f.failureCode == 0 {
					return
				}
				response = binary.BigEndian.AppendUint32(nil, f.failureCode)
				response = append(response, cqlString("fixture credential propagation pending")...)
			}
		case 7, 9:
			if len(request) < 4 || int(binary.BigEndian.Uint32(request)) > len(request)-4 {
				return
			}
			query := string(request[4 : 4+binary.BigEndian.Uint32(request)])
			opcode = 8
			switch {
			case header[4] == 9 && strings.Contains(query, ".roles WHERE role"):
				response = metadataPrepared(9, 1)
			case strings.HasPrefix(query, "ALTER ROLE "):
				f.readyAfter.Store(time.Now().Add(500 * time.Millisecond).UnixNano())
				f.rotated.Store(true)
				response = []byte{0, 0, 0, 1}
			default:
				response = poolHostRow()
			}
		case 10:
			opcode = 8
			if len(request) >= 3 && request[2] == 9 {
				response = rolePasswordRow()
			} else {
				response = poolHostRow()
			}
		case 13:
			opcode, response = 8, poolHostRow()
		case 11:
			opcode = 2
		default:
			return
		}
		header[0], header[1], header[4] = 0x84, 0, opcode
		binary.BigEndian.PutUint32(header[5:], uint32(len(response)))
		if _, err := connection.Write(append(header[:], response...)); err != nil || opcode == 0 {
			return
		}
	}
}

func TestManagementPasswordVerificationUsesFreshTLSAuthentication(t *testing.T) {
	next := []byte("fixture-next-password")
	seen := make(chan []byte, 64)
	cfg, _, _ := passwordEndpoint(t, true, func(conn net.Conn) { serveRotationEndpoint(conn, next, seen) })
	username, err := os.ReadFile(cfg.UsernameFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RotationPasswordFile = filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(cfg.RotationPasswordFile, next, 0600); err != nil {
		t.Fatal(err)
	}
	client := &Client{authenticatedRole: string(username), connection: cfg}
	if err := os.WriteFile(cfg.UsernameFile, []byte("changed-fixture-user"), 0600); err != nil {
		t.Fatal(err)
	}
	password := string(next)
	role := Role{Name: string(username), Login: true, Password: &password}
	if err := client.validateRoleCredentials(role); err != nil {
		t.Fatal("prepared handover did not validate")
	}
	if err := os.WriteFile(cfg.RotationPasswordFile, []byte("future-fixture-password"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := client.verifyRoleCredentials(ctx, role); err != nil {
		t.Fatal("new management credential was not verified")
	}
	if len(seen) == 0 {
		t.Fatal("verification did not authenticate a fresh connection")
	}
	for len(seen) > 0 {
		parts := bytes.Split(<-seen, []byte{0})
		if len(parts) != 3 || !bytes.Equal(parts[1], username) {
			t.Fatal("fresh credential verification authenticated a different identity")
		}
	}
	canceled, done := context.WithCancel(t.Context())
	done()
	if err := client.verifyRoleCredentials(canceled, role); !errors.Is(err, context.Canceled) {
		t.Fatal("verification lost context cancellation")
	}
}
