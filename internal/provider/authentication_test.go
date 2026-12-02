package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

func TestPasswordConfigurationAcceptsVerifiedTLSWithoutClientCertificate(t *testing.T) {
	server := providerserver.NewProtocol6(New("test")())()
	response, err := server.ValidateProviderConfig(t.Context(), &tfprotov6.ValidateProviderConfigRequest{
		Config: &tfprotov6.DynamicValue{JSON: []byte(`{
            "host": "db.example.org:9142",
            "ca_cert_file": "/fixture/ca.crt",
            "auth_mode": "password",
            "auth_password": {
                "username_file": "/fixture/username",
                "password_file": "/fixture/password"
            }
        }`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range response.Diagnostics {
		if diagnostic.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("valid password authentication over verified TLS rejected: %s: %s", diagnostic.Summary, diagnostic.Detail)
		}
	}
}

func TestAuthenticationConfigurationRejectsAmbiguousAndIncompleteModes(t *testing.T) {
	identity := map[string]any{"cert_file": "/fixture/client.crt", "key_file": "/fixture/client.key"}
	password := map[string]any{"username_file": "/fixture/username", "password_file": "/fixture/password"}
	for _, tc := range []struct {
		name     string
		mode     any
		tls      any
		password any
		valid    bool
	}{
		{"existing certificate configuration", nil, identity, nil, true},
		{"explicit certificate", "certificate", identity, nil, true},
		{"password TLS", "password", nil, password, true},
		{"password mutual TLS", "password", identity, password, true},
		{"explicit rotation recovery", "password", identity, map[string]any{"username_file": "/fixture/username", "password_file": "/fixture/current", "rotation_password_file": "/fixture/next"}, true},
		{"same rotation credential file", "password", identity, map[string]any{"username_file": "/fixture/username", "password_file": "/fixture/current", "rotation_password_file": "/fixture/current"}, false},
		{"empty rotation credential file", "password", nil, map[string]any{"username_file": "/fixture/username", "password_file": "/fixture/current", "rotation_password_file": ""}, false},
		{"unknown mode", "automatic", identity, nil, false},
		{"empty mode", "", identity, nil, false},
		{"default certificate without identity", nil, nil, nil, false},
		{"certificate without identity", "certificate", nil, nil, false},
		{"certificate with password", "certificate", identity, password, false},
		{"password without credentials", "password", identity, nil, false},
		{"password without username", "password", nil, map[string]any{"password_file": "/fixture/password"}, false},
		{"password without password", "password", nil, map[string]any{"username_file": "/fixture/username"}, false},
		{"incomplete client identity", "password", map[string]any{"cert_file": "/fixture/client.crt"}, password, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := json.Marshal(map[string]any{"host": "db.example.org:9142", "ca_cert_file": "/fixture/ca.crt", "auth_mode": tc.mode, "auth_tls": tc.tls, "auth_password": tc.password})
			if err != nil {
				t.Fatal(err)
			}
			server := providerserver.NewProtocol6(New("test")())()
			response, err := server.ValidateProviderConfig(t.Context(), &tfprotov6.ValidateProviderConfigRequest{Config: &tfprotov6.DynamicValue{JSON: config}})
			if err != nil {
				t.Fatal(err)
			}
			hasError := false
			for _, d := range response.Diagnostics {
				hasError = hasError || d.Severity == tfprotov6.DiagnosticSeverityError
			}
			if hasError == tc.valid {
				t.Fatalf("configuration accepted=%t; expected accepted=%t", !hasError, tc.valid)
			}
		})
	}
}

func TestConfigurePasswordModePassesCredentialFilesToCQL(t *testing.T) {
	server := providerserver.NewProtocol6(New("test")())()
	response, err := server.ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{Config: &tfprotov6.DynamicValue{JSON: []byte(`{
        "host":"db.example.org:9142", "ca_cert_file":"/fixture/ca.crt", "auth_mode":"password",
        "auth_password":{"username_file":"/fixture/nonexistent-username", "password_file":"/fixture/nonexistent-password"}
    }`)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range response.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError && strings.Contains(d.Detail, "username_file") {
			return
		}
	}
	t.Fatal("password configuration did not reach the CQL credential-file validation")
}
