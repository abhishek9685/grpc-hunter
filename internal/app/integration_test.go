package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/abhishek9685/grpc-hunter/internal/lab"
)

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

func startLab(t *testing.T, opts ...grpc.ServerOption) string {
	t.Helper()
	fds, err := lab.LoadFiles()
	if err != nil {
		t.Fatalf("load lab protos: %v", err)
	}
	var l *lab.Lab
	if len(opts) == 0 {
		l, err = lab.NewServer(fds)
	} else {
		l, err = lab.NewServer(fds, opts...)
	}
	if err != nil {
		t.Fatalf("build lab: %v", err)
	}
	return serveLab(t, l)
}

func startLabNoReflection(t *testing.T) string {
	t.Helper()
	fds, err := lab.LoadFiles()
	if err != nil {
		t.Fatalf("load lab protos: %v", err)
	}
	l, err := lab.NewServerNoReflection(fds)
	if err != nil {
		t.Fatalf("build lab: %v", err)
	}
	return serveLab(t, l)
}

func serveLab(t *testing.T, l *lab.Lab) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		_ = l.Server.Serve(lis)
	}()
	t.Cleanup(l.Server.Stop)
	return lis.Addr().String()
}

func newTestClient(t *testing.T, opts GlobalOpts) *Client {
	t.Helper()
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Second
	}
	c, err := New(opts)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

const (
	methodGetBalance = "bank.v1.BankService.GetBalance"
	methodGetAccount = "bank.v1.BankService.GetAccount"
	methodGetSecure  = "bank.v1.BankService.GetAccountSecure"
	methodTransfer   = "bank.v1.BankService.TransferMoney"
	methodLookupUser = "users.v1.UserService.LookupUser"
	methodCreateUser = "users.v1.UserService.CreateUser"
	methodSubscribe  = "events.v1.EventService.Subscribe"
	methodPublish    = "events.v1.EventService.Publish"
	aliceToken       = "Bearer user-1001"
	bobToken         = "Bearer user-1002"
	adminToken       = "Bearer admin-token"
	bodyAccount1     = `{"account_id":"acc-1001"}`
)

// ---------------------------------------------------------------------------
// Enumeration & schema
// ---------------------------------------------------------------------------

func TestIntegrationEnum(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	svcs, err := c.Res.ListServices()
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services, got %d", len(svcs))
	}
	total := 0
	for _, s := range svcs {
		total += len(s.GetMethods())
	}
	if total != 8 {
		t.Fatalf("expected 8 methods, got %d", total)
	}
	// Method resolution with and without leading slash.
	if _, err := c.Res.FindMethod("/" + methodGetBalance); err != nil {
		t.Fatalf("FindMethod with slash: %v", err)
	}
	if _, err := c.Res.FindMethod(methodGetBalance); err != nil {
		t.Fatalf("FindMethod without slash: %v", err)
	}
}

func TestIntegrationFindMethodErrors(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	if _, err := c.Res.FindMethod("nosuch.Service.Method"); err == nil {
		t.Fatal("expected error for unknown service")
	}
	if _, err := c.Res.FindMethod("bank.v1.BankService.NoSuchMethod"); err == nil {
		t.Fatal("expected error for unknown method")
	}
	if _, err := c.Res.FindMethod("garbage"); err == nil {
		t.Fatal("expected error for malformed symbol")
	}
}

// ---------------------------------------------------------------------------
// Dynamic call
// ---------------------------------------------------------------------------

func TestIntegrationCallGetBalanceUnauthenticated(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	md, err := c.Res.FindMethod(methodGetBalance)
	if err != nil {
		t.Fatal(err)
	}
	in, err := c.BuildMessage(md.GetInputType(), bodyAccount1)
	if err != nil {
		t.Fatal(err)
	}
	res := c.InvokeUnary(md, in, nil)
	if res.Status != "OK" {
		t.Fatalf("status = %s (%s)", res.Status, res.Error)
	}
	if !HasData(res.Response) {
		t.Fatalf("expected data in response, got %v", res.Response)
	}
}

func TestIntegrationBadBody(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	md, err := c.Res.FindMethod(methodGetBalance)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.BuildMessage(md.GetInputType(), `{"account_id":`); err == nil {
		t.Fatal("expected error for malformed JSON")
	}
	if _, err := c.BuildMessage(md.GetInputType(), `{"no_such_field":"x"}`); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

// ---------------------------------------------------------------------------
// Authz matrix
// ---------------------------------------------------------------------------

func TestIntegrationAuthzMissingAuth(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	findings, err := runAuthz(c, AuthzOpts{
		Method: methodGetBalance,
		Body:   bodyAccount1,
		Tokens: []string{"alice=" + aliceToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("expected MISSING_AUTH HIGH, got %v", findingTypes(findings))
	}
}

func TestIntegrationAuthzIDOR(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	findings, err := runAuthz(c, AuthzOpts{
		Method: methodGetAccount,
		Body:   bodyAccount1, // belongs to alice
		Tokens: []string{"alice=" + aliceToken, "bob=" + bobToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(findings, "IDOR_SUSPECT", "HIGH") {
		t.Fatalf("expected IDOR_SUSPECT HIGH, got %v", findingTypes(findings))
	}
	if hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("GetAccount enforces auth; MISSING_AUTH must not fire: %v", findingTypes(findings))
	}
}

func TestIntegrationAuthzSecureNoFindings(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	findings, err := runAuthz(c, AuthzOpts{
		Method: methodGetSecure,
		Body:   bodyAccount1,
		Tokens: []string{"alice=" + aliceToken, "bob=" + bobToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("secure endpoint must produce no findings, got %v", findingTypes(findings))
	}
}

func TestIntegrationAuthzCreateUserAdminOnly(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	findings, err := runAuthz(c, AuthzOpts{
		Method: methodCreateUser,
		Body:   `{"name":"Eve","email":"eve@example.com"}`,
		Tokens: []string{"alice=" + aliceToken, "admin=" + adminToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Severity == "HIGH" {
			t.Fatalf("admin-only endpoint produced HIGH finding: %v", findingTypes(findings))
		}
	}
}

func TestIntegrationAuthzTransferMoney(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	findings, err := runAuthz(c, AuthzOpts{
		Method: methodTransfer,
		Body:   `{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}`,
		Tokens: []string{"alice=" + aliceToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("expected MISSING_AUTH HIGH on TransferMoney, got %v", findingTypes(findings))
	}
}

func TestIntegrationAuthzRejectsStreamingMethod(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	if _, err := runAuthz(c, AuthzOpts{Method: methodPublish}); err == nil {
		t.Fatal("expected error when running authz against a streaming method")
	}
}

// ---------------------------------------------------------------------------
// Oracle
// ---------------------------------------------------------------------------

func TestIntegrationOracleLookupUser(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	rows, findings, err := runOracle(c, OracleOpts{
		Method: methodLookupUser,
		Field:  "user_id",
		Values: "u-1001,u-9999",
		Token:  aliceToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(rows))
	}
	if rows[0].Status != "OK" {
		t.Fatalf("u-1001 status = %s", rows[0].Status)
	}
	if rows[1].Status != "NotFound" {
		t.Fatalf("u-9999 status = %s", rows[1].Status)
	}
	if !hasFinding(findings, "ENUMERATION", "MEDIUM") {
		t.Fatalf("expected ENUMERATION, got %v", findingTypes(findings))
	}
	if !hasFinding(findings, "INFO_LEAK", "MEDIUM") {
		t.Fatalf("expected INFO_LEAK, got %v", findingTypes(findings))
	}
}

func TestIntegrationOracleFieldNotFound(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	if _, _, err := runOracle(c, OracleOpts{Method: methodLookupUser, Field: "nope", Values: "x"}); err == nil {
		t.Fatal("expected error for unknown field")
	}
}

// ---------------------------------------------------------------------------
// Fuzzer
// ---------------------------------------------------------------------------

func TestIntegrationFuzzTransferMoney(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	body := `{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}`
	rows, findings, err := runFuzz(c, FuzzOpts{Method: methodTransfer, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("fuzzer produced no rows")
	}
	// Baseline is OK; amount_cents=0 must yield InvalidArgument.
	foundDelta := false
	for _, r := range rows {
		if r.Field == "amount_cents" && r.Input == "0" && r.Status == "InvalidArgument" {
			foundDelta = true
		}
	}
	if !foundDelta {
		t.Fatalf("expected amount_cents=0 -> InvalidArgument delta, rows: %+v", rows)
	}
	if !hasFinding(findings, "STATUS_VARIANCE", "INFO") {
		t.Fatalf("expected STATUS_VARIANCE, got %v", findingTypes(findings))
	}
	for _, r := range rows {
		if r.Status == "Internal" || r.Status == "Unknown" {
			t.Fatalf("unexpected server error status on %s=%s: %+v", r.Field, r.Input, r)
		}
	}
}

// ---------------------------------------------------------------------------
// Streaming
// ---------------------------------------------------------------------------

func TestIntegrationStreamSubscribeMissingAuth(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	rows, findings, err := runStream(c, StreamOpts{Method: methodSubscribe, Body: `{"topic":"orders"}`})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Received != 3 {
		t.Fatalf("expected 3 streamed messages, got %+v", rows)
	}
	if !hasFinding(findings, "MISSING_AUTH_STREAM", "HIGH") {
		t.Fatalf("expected MISSING_AUTH_STREAM, got %v", findingTypes(findings))
	}
}

func TestIntegrationStreamPublishNoRateLimit(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	rows, findings, err := runStream(c, StreamOpts{
		Method:   methodPublish,
		Body:     `{"topic":"orders","payload":"hello"}`,
		Messages: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Sent != 500 {
		t.Fatalf("expected 500 sent messages, got %+v", rows)
	}
	if !hasFinding(findings, "MISSING_AUTH_STREAM", "HIGH") {
		t.Fatalf("expected MISSING_AUTH_STREAM, got %v", findingTypes(findings))
	}
	if !hasFinding(findings, "NO_RATE_LIMIT", "MEDIUM") {
		t.Fatalf("expected NO_RATE_LIMIT, got %v", findingTypes(findings))
	}
	if rows[0].Status != "OK" {
		t.Fatalf("expected OK status, got %s", rows[0].Status)
	}
}

func TestIntegrationStreamAll(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	rows, findings, err := runStream(c, StreamOpts{Messages: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected both streaming methods tested, got %d", len(rows))
	}
	if !hasFinding(findings, "MISSING_AUTH_STREAM", "HIGH") || !hasFinding(findings, "NO_RATE_LIMIT", "MEDIUM") {
		t.Fatalf("expected both stream findings, got %v", findingTypes(findings))
	}
}

func TestIntegrationStreamRejectsUnary(t *testing.T) {
	c := newTestClient(t, GlobalOpts{Addr: startLab(t), Insecure: true})
	if _, _, err := runStream(c, StreamOpts{Method: methodGetBalance}); err == nil {
		t.Fatal("expected error when running stream against a unary method")
	}
}

// ---------------------------------------------------------------------------
// TLS / mTLS
// ---------------------------------------------------------------------------

type certBundle struct {
	caCert, serverCert, serverKey, clientCert, clientKey string
}

func makeCerts(t *testing.T) certBundle {
	t.Helper()
	dir := t.TempDir()
	write := func(name, typ string, der []byte) string {
		path := filepath.Join(dir, name)
		b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "grpc-hunter-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	issue := func(cn string, serial int64, dns []string, ips []net.IP, usage x509.ExtKeyUsage) (certPath, keyPath string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dns,
			IPAddresses:  ips,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.ReplaceAll(cn, " ", "_")
		return write(name+".crt", "CERTIFICATE", der), write(name+".key", "EC PRIVATE KEY", keyDER)
	}

	b := certBundle{}
	b.caCert = write("ca.crt", "CERTIFICATE", caDER)
	b.serverCert, b.serverKey = issue("localhost", 2, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	b.clientCert, b.clientKey = issue("test-client", 3, nil, nil, x509.ExtKeyUsageClientAuth)
	return b
}

func TestIntegrationTLS(t *testing.T) {
	certs := makeCerts(t)
	serverCreds, err := credentials.NewServerTLSFromFile(certs.serverCert, certs.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	addr := startLab(t, grpc.Creds(serverCreds))

	c := newTestClient(t, GlobalOpts{Addr: addr, CAFile: certs.caCert})
	svcs, err := c.Res.ListServices()
	if err != nil {
		t.Fatalf("ListServices over TLS: %v", err)
	}
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services over TLS, got %d", len(svcs))
	}
	findings, err := runAuthz(c, AuthzOpts{Method: methodGetBalance, Body: bodyAccount1})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("expected MISSING_AUTH over TLS, got %v", findingTypes(findings))
	}
}

func TestIntegrationTLSUntrustedServerFails(t *testing.T) {
	certs := makeCerts(t)
	serverCreds, err := credentials.NewServerTLSFromFile(certs.serverCert, certs.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	addr := startLab(t, grpc.Creds(serverCreds))

	// No -ca: system roots do not trust the test CA -> reflection probe must fail.
	c := newTestClient(t, GlobalOpts{Addr: addr, Timeout: 2 * time.Second})
	if c.Res.ReflectionEnabled() {
		t.Fatal("reflection should be unavailable against untrusted TLS server")
	}
	if _, err := c.Res.ListServices(); err == nil {
		t.Fatal("expected error listing services against untrusted TLS server")
	}
}

func TestIntegrationMTLS(t *testing.T) {
	certs := makeCerts(t)
	serverCert, err := tls.LoadX509KeyPair(certs.serverCert, certs.serverKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(certs.caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	serverCreds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	addr := startLab(t, grpc.Creds(serverCreds))

	// With client cert: works.
	c := newTestClient(t, GlobalOpts{Addr: addr, CAFile: certs.caCert, CertFile: certs.clientCert, KeyFile: certs.clientKey, Timeout: 3 * time.Second})
	svcs, err := c.Res.ListServices()
	if err != nil {
		t.Fatalf("mTLS ListServices: %v", err)
	}
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services over mTLS, got %d", len(svcs))
	}

	// Without client cert: must fail.
	c2 := newTestClient(t, GlobalOpts{Addr: addr, CAFile: certs.caCert, Timeout: 2 * time.Second})
	if _, err := c2.Res.ListServices(); err == nil {
		t.Fatal("expected failure without client certificate on mTLS server")
	}
}

// ---------------------------------------------------------------------------
// Reflection disabled + .proto fallback
// ---------------------------------------------------------------------------

func TestIntegrationReflectionDisabled(t *testing.T) {
	addr := startLabNoReflection(t)

	// Without local protos: clean, actionable error.
	c := newTestClient(t, GlobalOpts{Addr: addr, Insecure: true, Timeout: 2 * time.Second})
	if c.Res.ReflectionEnabled() {
		t.Fatal("reflection should be reported as disabled")
	}
	_, err := c.Res.ListServices()
	if err == nil {
		t.Fatal("expected error when reflection is disabled and no protos given")
	}
	if !strings.Contains(err.Error(), "reflection is not enabled") {
		t.Fatalf("error should mention disabled reflection, got: %v", err)
	}

	// With local protos: everything works.
	c2 := newTestClient(t, GlobalOpts{
		Addr:     addr,
		Insecure: true,
		ProtoDir: filepath.Join("..", "lab", "protos"),
		Timeout:  2 * time.Second,
	})
	svcs, err := c2.Res.ListServices()
	if err != nil {
		t.Fatalf("ListServices with proto fallback: %v", err)
	}
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services from proto fallback, got %d", len(svcs))
	}
	findings, err := runAuthz(c2, AuthzOpts{Method: methodGetBalance, Body: bodyAccount1})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("expected MISSING_AUTH with proto fallback, got %v", findingTypes(findings))
	}
}

// ---------------------------------------------------------------------------
// Failure modes
// ---------------------------------------------------------------------------

func TestIntegrationServerDown(t *testing.T) {
	// Grab a port and close it so nothing is listening.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	lis.Close()

	c := newTestClient(t, GlobalOpts{Addr: addr, Insecure: true, Timeout: 1 * time.Second})
	if c.Res.ReflectionEnabled() {
		t.Fatal("reflection cannot be enabled on a closed port")
	}
	if _, err := c.Res.ListServices(); err == nil {
		t.Fatal("expected error when server is unreachable")
	}
}

func TestIntegrationDialErrors(t *testing.T) {
	if _, err := New(GlobalOpts{Addr: "", Insecure: true}); err == nil {
		t.Fatal("expected error for empty address")
	}
	if _, err := New(GlobalOpts{Addr: "127.0.0.1:1", CAFile: "no-such-ca.pem"}); err == nil {
		t.Fatal("expected error for missing CA file")
	}
	if _, err := New(GlobalOpts{Addr: "127.0.0.1:1", CertFile: "x.pem"}); err == nil {
		t.Fatal("expected error for client cert without key")
	}
}
