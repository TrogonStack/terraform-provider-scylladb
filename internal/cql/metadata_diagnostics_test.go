package cql

import (
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPasswordMetadataFailuresDoNotExposeServerValues(t *testing.T) {
	const marker = "untrusted_metadata_marker"
	for _, mode := range []AuthenticationMode{AuthenticationPassword, AuthenticationCertificate} {
		for _, scenario := range []string{"version", "role read", "removal", "invalid privilege"} {
			t.Run(string(mode)+"/"+scenario, func(t *testing.T) {
				var skipped, validQueries, invalidQueries atomic.Int32
				cfg, _, _ := passwordEndpoint(t, true, func(connection net.Conn) {
					servePasswordPoolResponses(connection, mode == AuthenticationPassword, &skipped, &validQueries, &invalidQueries, func(opcode byte, request, token []byte) (byte, []byte) {
						return metadataResponse(opcode, request, scenario, marker)
					})
				})
				cfg.AuthMode = mode
				if mode == AuthenticationCertificate {
					cfg.UsernameFile, cfg.PasswordFile = "", ""
				}
				client, err := Open(t.Context(), cfg)
				if err != nil {
					t.Fatal("metadata test endpoint did not establish a CQL session")
				}
				defer client.Close()
				switch scenario {
				case "version":
					_, err = client.ExpandPrivileges(t.Context(), Target{Kind: AllKeyspaces}, []string{AllPermissions})
				case "role read":
					_, err = client.GetBindings(t.Context(), Target{Kind: AllKeyspaces})
				default:
					err = client.ReconcileBindings(t.Context(), Target{Kind: AllKeyspaces}, nil)
				}
				if err == nil {
					t.Fatal("metadata fixture did not fail the requested operation")
				}
				if strings.Contains(err.Error(), marker) != (mode == AuthenticationCertificate) {
					t.Fatal("remote metadata diagnostic did not respect authentication-mode privacy")
				}
				const desired = "invalid_desired_privilege"
				err = client.ReconcileBindings(t.Context(), Target{Kind: AllKeyspaces}, map[string][]string{"fixture": {desired}})
				if err == nil || !strings.Contains(err.Error(), desired) {
					t.Fatal("desired-input validation lost its detail")
				}
			})
		}
	}
}

func metadataResponse(opcode byte, request []byte, scenario, marker string) (byte, []byte) {
	if opcode == 9 {
		if len(request) < 4 {
			return 0, nil
		}
		query := string(request[4 : 4+binary.BigEndian.Uint32(request)])
		id, bindings := byte(0), 0
		switch {
		case strings.Contains(query, "SELECT DISTINCT role"):
			id = 1
		case strings.Contains(query, "SELECT permissions"):
			id, bindings = 2, 2
		case strings.Contains(query, "system_schema"):
			id, bindings = 3, 2
		case strings.Contains(query, "SELECT release_version"):
			id, bindings = 4, 1
		default:
			return 0, nil
		}
		return 8, metadataPrepared(id, bindings)
	}
	if opcode == 10 && len(request) >= 3 {
		switch request[2] {
		case 1:
			return 8, metadataRows("role", []string{marker}, false)
		case 2:
			if scenario == "role read" {
				return 0, append([]byte{0, 0, 0x21, 0}, cqlString("fixture permission denied")...)
			}
			permission := "SELECT"
			if scenario == "invalid privilege" {
				permission = marker
			}
			return 8, metadataRows("permissions", []string{permission}, true)
		case 3:
			return 8, metadataRows("table_name", nil, false)
		case 4:
			return 8, metadataRows("release_version", []string{marker}, false)
		}
	}
	if opcode == 7 && len(request) >= 4 && strings.HasPrefix(string(request[4:]), "REVOKE ") {
		return 0, append([]byte{0, 0, 0x21, 0}, cqlString("fixture revoke denied")...)
	}
	return 0, nil
}

func metadataPrepared(id byte, bindings int) []byte {
	response := []byte{0, 0, 0, 4, 0, 1, id, 0, 0, 0, 1}
	response = binary.BigEndian.AppendUint32(response, uint32(bindings))
	response = append(response, 0, 0, 0, 0)
	response = append(response, cqlString("system")...)
	response = append(response, cqlString("fixture")...)
	for range bindings {
		response = append(response, cqlString("argument")...)
		response = append(response, 0, 10)
	}
	return append(response, 0, 0, 0, 0, 0, 0, 0, 0)
}

func metadataRows(column string, values []string, set bool) []byte {
	response := []byte{0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1}
	response = append(response, cqlString("system")...)
	response = append(response, cqlString("fixture")...)
	response = append(response, cqlString(column)...)
	if set {
		response = append(response, 0, 34, 0, 10)
	} else {
		response = append(response, 0, 10)
	}
	count := len(values)
	response = binary.BigEndian.AppendUint32(response, uint32(count))
	for _, value := range values {
		data := []byte(value)
		if set {
			data = binary.BigEndian.AppendUint32(nil, 1)
			data = binary.BigEndian.AppendUint32(data, uint32(len(value)))
			data = append(data, value...)
		}
		response = binary.BigEndian.AppendUint32(response, uint32(len(data)))
		response = append(response, data...)
	}
	return response
}
