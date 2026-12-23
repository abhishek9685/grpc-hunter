// Package dial establishes gRPC client connections with support for
// plaintext, TLS with system roots, custom CA, and mutual TLS.
package dial

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

// Version of grpc-hunter.
const Version = "1.0.0"

// Options controls how the client connects to the target.
type Options struct {
	Addr       string
	Insecure   bool
	CAFile     string
	CertFile   string
	KeyFile    string
	ServerName string
	Timeout    time.Duration
	UserAgent  string
}

// Connect dials the target and returns a client connection.
// The connection is established lazily on first RPC; callers get errors
// on the first operation if the target is unreachable.
func Connect(opts Options) (*grpc.ClientConn, error) {
	if opts.Addr == "" {
		return nil, fmt.Errorf("target address is empty")
	}
	var creds credentials.TransportCredentials
	if opts.Insecure {
		creds = insecure.NewCredentials()
	} else {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if opts.ServerName != "" {
			tlsCfg.ServerName = opts.ServerName
		}
		if opts.CAFile != "" {
			pem, err := os.ReadFile(opts.CAFile)
			if err != nil {
				return nil, fmt.Errorf("reading CA file %q: %w", opts.CAFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no valid certificates found in CA file %q", opts.CAFile)
			}
			tlsCfg.RootCAs = pool
		}
		if opts.CertFile != "" {
			if opts.KeyFile == "" {
				return nil, fmt.Errorf("client certificate %q requires -key <file>", opts.CertFile)
			}
			cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("loading client certificate/key: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		creds = credentials.NewTLS(tlsCfg)
	}

	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithUserAgent(opts.UserAgent),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	}
	return grpc.NewClient(opts.Addr, dialOpts...)
}
