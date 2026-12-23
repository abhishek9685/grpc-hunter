// Command grpc-hunter is a standalone gRPC security testing suite:
// enumeration, dynamic calls, auth-matrix testing, status-code oracles,
// type-aware fuzzing and streaming abuse tests.
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/abhishek9685/grpc-hunter/internal/app"
	"github.com/abhishek9685/grpc-hunter/internal/dial"
)

// stringList is a repeatable string flag (e.g. -token a=1 -token b=2).
type stringList []string

func (s *stringList) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func globalFlags(fs *flag.FlagSet, opts *app.GlobalOpts) {
	fs.StringVar(&opts.Addr, "addr", "127.0.0.1:50051", "target address (host:port)")
	fs.BoolVar(&opts.Insecure, "insecure", false, "use plaintext (no TLS)")
	fs.StringVar(&opts.CAFile, "ca", "", "CA certificate file (PEM) to verify the server")
	fs.StringVar(&opts.CertFile, "cert", "", "client certificate file (PEM) for mTLS")
	fs.StringVar(&opts.KeyFile, "key", "", "client private key file (PEM) for mTLS")
	fs.StringVar(&opts.ServerName, "servername", "", "override TLS server name (SNI / verification)")
	fs.StringVar(&opts.ProtoDir, "proto", "", "directory with .proto files (fallback when server reflection is disabled)")
	fs.DurationVar(&opts.Timeout, "timeout", 10*time.Second, "per-RPC timeout")
	fs.BoolVar(&opts.Verbose, "verbose", false, "log outgoing metadata for unary calls to stderr")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enum":
		err = cmdEnum(os.Args[2:])
	case "describe":
		err = cmdDescribe(os.Args[2:])
	case "call":
		err = cmdCall(os.Args[2:])
	case "authz":
		err = cmdAuthz(os.Args[2:])
	case "oracle":
		err = cmdOracle(os.Args[2:])
	case "fuzz":
		err = cmdFuzz(os.Args[2:])
	case "stream":
		err = cmdStream(os.Args[2:])
	case "version":
		fmt.Println("grpc-hunter " + dial.Version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "[-] unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`grpc-hunter - standalone gRPC security testing suite

Usage:
  grpc-hunter <command> [flags]

Commands:
  enum       List all services and methods (server reflection)
  describe   Show request/response schemas for a service
  call       Invoke one method with a JSON body
  authz      Auth matrix: same call as no-auth + multiple principals, diff responses
  oracle     Vary one field through values, diff status codes/errors (enumeration, info leaks)
  fuzz       Type-aware boundary fuzzing with baseline diffing
  stream     Test streaming endpoints (missing auth, rate limiting)
  version    Print version

Global flags (accepted by every command):
  -addr host:port       target address (default 127.0.0.1:50051)
  -insecure             use plaintext instead of TLS
  -ca file.pem          CA cert to verify the server (self-signed targets)
  -cert file.pem        client certificate for mTLS
  -key file.pem         client private key for mTLS
  -servername name      override TLS server name
  -proto dir            .proto files fallback when reflection is disabled
  -timeout duration     per-RPC timeout (default 10s)
  -verbose              log outgoing metadata for unary calls to stderr

Examples:
  grpc-hunter enum -addr 10.0.0.5:8443 -ca ca.pem
  grpc-hunter authz -method /bank.v1.BankService/GetBalance -body '{"account_id":"acc-1001"}' \
      -token alice=Bearer user-1001 -token bob=Bearer user-1002
  grpc-hunter oracle -method /users.v1.UserService/LookupUser -field user_id -values u-1001,u-9999 \
      -token alice=Bearer user-1001
  grpc-hunter fuzz -method /bank.v1.BankService/TransferMoney -body '{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}'
  grpc-hunter stream -addr 127.0.0.1:50051 -insecure -messages 2000
`)
}

// ---------------------------------------------------------------------------
// Subcommand wiring
// ---------------------------------------------------------------------------

func cmdEnum(args []string) error {
	fs := flag.NewFlagSet("enum", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunEnum(c, app.EnumOpts{JSONOut: *jsonOut})
}

func cmdDescribe(args []string) error {
	fs := flag.NewFlagSet("describe", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	service := fs.String("service", "", "fully-qualified service name (e.g. bank.v1.BankService)")
	method := fs.String("method", "", "limit to one method name")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *service == "" {
		return fmt.Errorf("describe requires -service <name>")
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunDescribe(c, app.DescribeOpts{Service: *service, Method: *method, JSONOut: *jsonOut})
}

func cmdCall(args []string) error {
	fs := flag.NewFlagSet("call", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	method := fs.String("method", "", "full method name, e.g. /bank.v1.BankService/GetBalance")
	body := fs.String("body", "", "request body JSON (inline or @file.json)")
	var meta stringList
	fs.Var(&meta, "meta", "extra metadata, repeatable: -meta key=value")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *method == "" {
		return fmt.Errorf("call requires -method <service.Method>")
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunCall(c, app.CallOpts{Method: *method, Body: *body, Meta: meta, JSONOut: *jsonOut})
}

func cmdAuthz(args []string) error {
	fs := flag.NewFlagSet("authz", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	method := fs.String("method", "", "full method name (unary)")
	body := fs.String("body", "", "request body JSON (inline or @file.json)")
	var tokens stringList
	fs.Var(&tokens, "token", "principal variant, repeatable: -token label=headerValue (e.g. alice=Bearer user-1001)")
	var meta stringList
	fs.Var(&meta, "meta", "baseline metadata applied to all variants: -meta key=value")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *method == "" {
		return fmt.Errorf("authz requires -method <service.Method>")
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunAuthz(c, app.AuthzOpts{Method: *method, Body: *body, Tokens: tokens, Meta: meta, JSONOut: *jsonOut})
}

func cmdOracle(args []string) error {
	fs := flag.NewFlagSet("oracle", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	method := fs.String("method", "", "full method name (unary)")
	field := fs.String("field", "", "request field to vary")
	values := fs.String("values", "", "comma-separated candidate values")
	token := fs.String("token", "", "authorization header value for all requests")
	body := fs.String("body", "", "base request body JSON (other fields are kept)")
	var meta stringList
	fs.Var(&meta, "meta", "baseline metadata: -meta key=value")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *method == "" || *field == "" || *values == "" {
		return fmt.Errorf("oracle requires -method, -field and -values")
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunOracle(c, app.OracleOpts{Method: *method, Field: *field, Values: *values, Token: *token, Body: *body, Meta: meta, JSONOut: *jsonOut})
}

func cmdFuzz(args []string) error {
	fs := flag.NewFlagSet("fuzz", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	method := fs.String("method", "", "full method name (unary)")
	body := fs.String("body", "", "baseline request body JSON")
	var meta stringList
	fs.Var(&meta, "meta", "metadata for all requests: -meta key=value")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *method == "" {
		return fmt.Errorf("fuzz requires -method <service.Method>")
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunFuzz(c, app.FuzzOpts{Method: *method, Body: *body, Meta: meta, JSONOut: *jsonOut})
}

func cmdStream(args []string) error {
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	var opts app.GlobalOpts
	globalFlags(fs, &opts)
	method := fs.String("method", "", "limit to one streaming method (default: all)")
	body := fs.String("body", "", "request body JSON for the first message")
	token := fs.String("token", "", "authorization header value (omit to test unauthenticated)")
	var meta stringList
	fs.Var(&meta, "meta", "baseline metadata: -meta key=value")
	messages := fs.Int("messages", 1000, "flood size for client-stream/bidi endpoints")
	jsonOut := fs.Bool("json", false, "machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := app.New(opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return app.RunStream(c, app.StreamOpts{Method: *method, Body: *body, Token: *token, Meta: meta, Messages: *messages, JSONOut: *jsonOut})
}
