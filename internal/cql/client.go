package cql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/apache/cassandra-gocql-driver/v2"
)

type Config struct {
	Host, CAFile, CertFile, KeyFile, SystemAuthKeyspace string
}

type Client struct {
	session      *gocql.Session
	authKeyspace string
}

func Open(ctx context.Context, cfg Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, err := endpoint(cfg.Host)
	if err != nil {
		return nil, err
	}
	keyspace, err := authorizationKeyspace(cfg.SystemAuthKeyspace)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate and key: %w", err)
	}
	ca, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("CA file contains no trusted certificates")
	}
	cluster := gocql.NewCluster(host)
	cluster.Port = port
	cluster.ProtoVersion = 4
	cluster.DisableInitialHostLookup = true
	cluster.Events.DisableNodeStatusEvents = true
	cluster.Events.DisableTopologyEvents = true
	cluster.Events.DisableSchemaEvents = true
	cluster.Metadata.CacheMode = gocql.Disabled
	cluster.Authenticator = certificateAuthenticator{}
	cluster.HostDialer = mutualTLSDialer{
		serverName: host, roots: roots, cert: cert, timeout: cluster.ConnectTimeout,
	}

	// The driver has a bounded connection timeout but no context-aware session constructor.
	type result struct {
		session *gocql.Session
		err     error
	}
	ready := make(chan result)
	go func() {
		s, err := cluster.CreateSession()
		select {
		case ready <- result{s, err}:
		case <-ctx.Done():
			if s != nil {
				s.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ready:
		if r.err != nil {
			return nil, fmt.Errorf("connect to CQL endpoint: %w", r.err)
		}
		return &Client{session: r.session, authKeyspace: keyspace}, nil
	}
}

func (c *Client) Close() { c.session.Close() }

var unquotedIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

func authorizationKeyspace(input string) (string, error) {
	if input == "" {
		return "system", nil
	}
	if !unquotedIdentifier.MatchString(input) {
		return "", errors.New("system_auth_keyspace must be an unquoted CQL identifier")
	}
	return strings.ToLower(input), nil
}

func endpoint(value string) (string, int, error) {
	if value == "" || strings.ContainsAny(value, " /?#@\t\r\n") {
		return "", 0, errors.New("expected a CQL hostname or IP address and optional port")
	}
	if ip := net.ParseIP(value); ip != nil {
		return value, 9042, nil
	}
	if !strings.ContainsAny(value, ":[]") {
		return value, 9042, nil
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return "", 0, errors.New("invalid CQL endpoint, specify host:port or [IPv6]:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("CQL port must be between 1 and 65535")
	}
	return host, port, nil
}

type mutualTLSDialer struct {
	serverName string
	roots      *x509.CertPool
	cert       tls.Certificate
	timeout    time.Duration
}

func (d mutualTLSDialer) DialHost(ctx context.Context, host *gocql.HostInfo) (*gocql.DialedHost, error) {
	requested := false
	config := &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: d.roots, ServerName: d.serverName,
		GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := request.SupportsCertificate(&d.cert); err != nil {
				return nil, err
			}
			requested = true
			return &d.cert, nil
		},
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: d.timeout}, Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", host.ConnectAddressAndPort())
	if err != nil {
		return nil, err
	}
	if !requested {
		_ = conn.Close()
		return nil, errors.New("TLS server did not request a client certificate")
	}
	return &gocql.DialedHost{Conn: conn, DisableCoalesce: true}, nil
}

type certificateAuthenticator struct{}

func (certificateAuthenticator) Challenge(class []byte) ([]byte, gocql.Authenticator, error) {
	switch string(class) {
	case "org.apache.cassandra.auth.MutualTlsAuthenticator", "org.apache.cassandra.auth.MutualTlsWithPasswordFallbackAuthenticator":
		// Cassandra requires a non-null, zero-length AUTH_RESPONSE for a TLS identity.
		return []byte{}, certificateNegotiated{}, nil
	default:
		return nil, nil, errors.New("server requested an unsupported authenticator for certificate authentication")
	}
}
func (certificateAuthenticator) Success([]byte) error { return nil }

type certificateNegotiated struct{}

func (certificateNegotiated) Challenge([]byte) ([]byte, gocql.Authenticator, error) {
	return nil, nil, errors.New("unexpected additional authentication challenge after certificate exchange")
}
func (certificateNegotiated) Success([]byte) error { return nil }

func (c *Client) exists(ctx context.Context, stmt string, args ...any) (bool, error) {
	var name string
	err := c.session.Query(stmt, args...).ScanContext(ctx, &name)
	if errors.Is(err, gocql.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}
