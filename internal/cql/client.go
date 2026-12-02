package cql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/apache/cassandra-gocql-driver/v2"
)

type AuthenticationMode string

const (
	AuthenticationCertificate AuthenticationMode = "certificate"
	AuthenticationPassword    AuthenticationMode = "password"
)

type Config struct {
	AuthMode                                            AuthenticationMode
	UsernameFile, PasswordFile, RotationPasswordFile    string
	Host, CAFile, CertFile, KeyFile, SystemAuthKeyspace string
}

type Client struct {
	session           *gocql.Session
	authKeyspace      string
	connection        Config
	authenticatedRole string
	passwordAuth      *livePasswordAuthenticator
}

type sessionOptions struct {
	rejected *atomic.Bool
	identity *string
	password *string
}

func Open(ctx context.Context, cfg Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.RotationPasswordFile == "" {
		return open(ctx, cfg, sessionOptions{})
	}
	if cfg.AuthMode != AuthenticationPassword {
		return nil, errors.New("rotation_password_file requires explicit password authentication")
	}
	if cfg.RotationPasswordFile == cfg.PasswordFile {
		return nil, errors.New("rotation_password_file must differ from password_file")
	}
	var rejected atomic.Bool
	var identity string
	client, err := open(ctx, cfg, sessionOptions{rejected: &rejected, identity: &identity})
	if err == nil || !rejected.Load() || ctx.Err() != nil {
		return client, err
	}
	rotation := cfg
	rotation.PasswordFile = cfg.RotationPasswordFile
	rotation.RotationPasswordFile = ""
	client, err = open(ctx, rotation, sessionOptions{identity: &identity})
	if client != nil {
		client.connection = cfg
	}
	return client, err
}

func open(ctx context.Context, cfg Config, options sessionOptions) (*Client, error) {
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
	mode := cfg.AuthMode
	if mode == "" {
		mode = AuthenticationCertificate
	}
	if mode != AuthenticationCertificate && mode != AuthenticationPassword {
		return nil, errors.New("auth_mode must be certificate or password")
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return nil, errors.New("both TLS client certificate and private key files are required when either is configured")
	}
	if mode == AuthenticationCertificate && (cfg.UsernameFile != "" || cfg.PasswordFile != "") {
		return nil, errors.New("password credentials cannot be configured in certificate authentication mode")
	}
	if mode == AuthenticationCertificate && cfg.CertFile == "" {
		return nil, errors.New("certificate authentication requires a TLS client certificate and private key")
	}
	var authenticator gocql.Authenticator = certificateAuthenticator{}
	var authenticatedRole string
	var passwordAuth *livePasswordAuthenticator
	if mode == AuthenticationPassword {
		var username string
		if options.identity != nil && *options.identity != "" {
			username = *options.identity
		} else {
			username, err = readCredential(cfg.UsernameFile, "username_file")
			if err != nil {
				return nil, err
			}
			if options.identity != nil {
				*options.identity = username
			}
		}
		var password string
		if options.password != nil {
			password = *options.password
		} else {
			password, err = readCredential(cfg.PasswordFile, "password_file")
			if err != nil {
				return nil, err
			}
		}
		passwordAuth = newLivePasswordAuthenticator(username, password)
		authenticator = passwordAuth
		authenticatedRole = username
	}
	var cert tls.Certificate
	if cfg.CertFile != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, errors.New("could not load matching TLS client certificate and private key")
		}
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
	cluster.Authenticator = authenticator
	cluster.Logger = gocql.NewLogger(gocql.LogLevelNone)
	cluster.HostDialer = verifiedTLSDialer{
		serverName: host, roots: roots, cert: cert, timeout: cluster.ConnectTimeout, requirePassword: mode == AuthenticationPassword, rejected: options.rejected,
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
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("could not connect or authenticate to the CQL endpoint; verify the endpoint, CA bundle, authentication mode and credential files")
		}
		return &Client{session: r.session, authKeyspace: keyspace, connection: cfg, authenticatedRole: authenticatedRole, passwordAuth: passwordAuth}, nil
	}
}

func readCredential(path, field string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s is required for password authentication", field)
	}
	file, err := os.Open(path) // #nosec G304 -- Credential paths are intentionally configured by the operator.
	if err != nil {
		return "", fmt.Errorf("cannot open %s", field)
	}
	defer func() { _ = file.Close() }()
	const limit = 64 * 1024
	contents, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", fmt.Errorf("cannot read %s", field)
	}
	if len(contents) == 0 || len(contents) > limit || !utf8.Valid(contents) || strings.ContainsRune(string(contents), 0) {
		return "", fmt.Errorf("%s must contain nonempty UTF-8 credentials without NUL and at most 64 KiB", field)
	}
	return string(contents), nil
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

type verifiedTLSDialer struct {
	serverName      string
	roots           *x509.CertPool
	cert            tls.Certificate
	timeout         time.Duration
	requirePassword bool
	rejected        *atomic.Bool
}

func (d verifiedTLSDialer) DialHost(ctx context.Context, host *gocql.HostInfo) (*gocql.DialedHost, error) {
	requested := false
	config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: d.roots, ServerName: d.serverName}
	if len(d.cert.Certificate) > 0 {
		config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := request.SupportsCertificate(&d.cert); err != nil {
				return nil, err
			}
			requested = true
			return &d.cert, nil
		}
	}

	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: d.timeout}, Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", host.ConnectAddressAndPort())
	if err != nil {
		return nil, err
	}
	if len(d.cert.Certificate) > 0 && !requested {
		_ = conn.Close()
		return nil, errors.New("TLS server did not request a client certificate")
	}
	if d.requirePassword {
		conn = &passwordConnection{Conn: conn, rejected: d.rejected}
	}
	return &gocql.DialedHost{Conn: conn, DisableCoalesce: true}, nil
}

type passwordAuthenticator struct {
	username, password string
}

type passwordSnapshot struct{ value string }

type livePasswordAuthenticator struct {
	username string
	current  atomic.Pointer[passwordSnapshot]
}

func newLivePasswordAuthenticator(username, password string) *livePasswordAuthenticator {
	authenticator := &livePasswordAuthenticator{username: username}
	authenticator.setPassword(password)
	return authenticator
}

func (a *livePasswordAuthenticator) setPassword(password string) {
	a.current.Store(&passwordSnapshot{value: password})
}

func (a *livePasswordAuthenticator) Challenge(class []byte) ([]byte, gocql.Authenticator, error) {
	password := a.current.Load()
	if password == nil {
		return nil, nil, errors.New("password authentication state is unavailable")
	}
	return (passwordAuthenticator{username: a.username, password: password.value}).Challenge(class)
}

func (*livePasswordAuthenticator) Success([]byte) error {
	return errors.New("password authentication was not negotiated")
}

func (a passwordAuthenticator) Challenge(class []byte) ([]byte, gocql.Authenticator, error) {
	if string(class) != "org.apache.cassandra.auth.PasswordAuthenticator" {
		return nil, nil, errors.New("server requested an unsupported authenticator for password authentication")
	}
	auth := gocql.PasswordAuthenticator{Username: a.username, Password: a.password, AllowedAuthenticators: []string{"org.apache.cassandra.auth.PasswordAuthenticator"}}
	token, _, err := auth.Challenge(class)
	if err != nil {
		return nil, nil, errors.New("could not prepare password authentication")
	}
	return token, passwordNegotiated{}, nil
}

func (passwordAuthenticator) Success([]byte) error {
	return errors.New("password authentication was not negotiated")
}

type passwordNegotiated struct{}

func (passwordNegotiated) Challenge([]byte) ([]byte, gocql.Authenticator, error) {
	return nil, nil, errors.New("unexpected additional password authentication challenge")
}

func (passwordNegotiated) Success([]byte) error { return nil }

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
	return err == nil, c.queryError("check database object", err)
}

func (c *Client) queryError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var request gocql.RequestError
	if errors.As(err, &request) {
		category := "database rejected the request"
		if request.Code() == gocql.ErrCodeUnauthorized {
			category = "database denied authorization"
		}
		return fmt.Errorf("could not %s: %s (CQL code 0x%04x); inspect protected database logs for details", operation, category, request.Code())
	}
	return fmt.Errorf("could not %s: CQL request failed; verify connectivity and inspect protected database logs for details", operation)
}
