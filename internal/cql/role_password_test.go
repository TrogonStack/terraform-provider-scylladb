package cql

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRolePasswordStatementsAndProtectedFailures(t *testing.T) {
	for _, mode := range []AuthenticationMode{AuthenticationPassword, AuthenticationCertificate} {
		t.Run(string(mode), func(t *testing.T) {
			password := "generated'quote-" + t.Name()
			var failed atomic.Bool
			var mu sync.Mutex
			var statements []string
			var skipped, validQueries, invalidQueries atomic.Int32
			cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
				servePasswordPoolResponses(connection, mode == AuthenticationPassword, &skipped, &validQueries, &invalidQueries, func(opcode byte, request, _ []byte) (byte, []byte) {
					if opcode == 9 {
						return 8, metadataPrepared(9, 1)
					}
					if opcode == 10 {
						return 8, rolePasswordRow()
					}
					if opcode != 7 || len(request) < 4 {
						return 0, nil
					}
					size := int(binary.BigEndian.Uint32(request))
					if size > len(request)-4 {
						return 0, nil
					}
					statement := string(request[4 : 4+size])
					if !strings.HasPrefix(statement, "CREATE ROLE ") && !strings.HasPrefix(statement, "ALTER ROLE ") {
						return 0, nil
					}
					mu.Lock()
					statements = append(statements, statement)
					mu.Unlock()
					if failed.Load() {
						message := statement + " " + password + " " + strconv.Quote(password) + " " + base64.StdEncoding.EncodeToString([]byte(password))
						return 0, append([]byte{0, 0, 0x22, 0}, cqlString(message)...)
					}
					return 8, []byte{0, 0, 0, 1}
				})
			})
			cfg.AuthMode = mode
			if mode == AuthenticationCertificate {
				cfg.UsernameFile, cfg.PasswordFile = "", ""
			}
			client, err := Open(t.Context(), cfg)
			if err != nil {
				t.Fatal("role fixture could not establish a CQL session")
			}
			defer client.Close()
			role := Role{Name: "quoted\"role", Password: &password}
			if err := client.CreateRole(t.Context(), role); err != nil {
				t.Fatal("role fixture rejected password creation")
			}
			if err := client.UpdateRole(t.Context(), role); err != nil {
				t.Fatal("role fixture rejected password rotation")
			}
			mu.Lock()
			captured := append([]string(nil), statements...)
			mu.Unlock()
			if len(captured) != 2 {
				t.Fatal("password creation and rotation did not each issue one statement")
			}
			for _, statement := range captured {
				if !strings.Contains(statement, "\"quoted\"\"role\"") || !strings.Contains(statement, "PASSWORD = '"+strings.ReplaceAll(password, "'", "''")+"'") {
					t.Fatal("role identifier or password literal was not safely quoted")
				}
			}
			failed.Store(true)
			for _, write := range []func() error{
				func() error { return client.CreateRole(t.Context(), role) },
				func() error { return client.UpdateRole(t.Context(), role) },
			} {
				err := write()
				if err == nil || errors.Unwrap(err) != nil {
					t.Fatal("password query error was missing or retained an opaque cause")
				}
				for _, value := range []string{password, strconv.Quote(password), base64.StdEncoding.EncodeToString([]byte(password)), "CREATE ROLE", "ALTER ROLE"} {
					if strings.Contains(err.Error(), value) {
						t.Fatal("password query diagnostic exposed credential material or statement text")
					}
				}
			}
		})
	}
}

func rolePasswordRow() []byte {
	response := []byte{0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3}
	response = append(response, cqlString("system")...)
	response = append(response, cqlString("roles")...)
	for _, column := range []string{"can_login", "is_superuser"} {
		response = append(response, cqlString(column)...)
		response = append(response, 0, 4)
	}
	response = append(response, cqlString("member_of")...)
	response = append(response, 0, 34, 0, 10, 0, 0, 0, 1)
	response = append(response, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0)
	return append(response, 0, 0, 0, 4, 0, 0, 0, 0)
}

func TestRolePasswordValidationPrecedesQueries(t *testing.T) {
	for _, password := range []string{"", "contains\x00nul", string([]byte{255}), strings.Repeat("x", 64*1024+1)} {
		client := &Client{}
		for _, write := range []func() error{
			func() error { return client.CreateRole(t.Context(), Role{Name: "fixture", Password: &password}) },
			func() error { return client.UpdateRole(t.Context(), Role{Name: "fixture", Password: &password}) },
		} {
			err := write()
			if err == nil || (password != "" && strings.Contains(err.Error(), password)) {
				t.Fatal("invalid password did not fail with a value-free diagnostic before queries")
			}
		}
	}
}
