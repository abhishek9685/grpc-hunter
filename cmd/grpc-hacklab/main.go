// Command grpc-hacklab runs the deliberately vulnerable gRPC lab used to
// demonstrate grpc-hunter.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/abhishek9685/grpc-hunter/internal/lab"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:50051", "listen address (host:port)")
	tlsCert := flag.String("tls-cert", "", "serve TLS using this certificate file (PEM)")
	tlsKey := flag.String("tls-key", "", "serve TLS using this private key file (PEM)")
	noReflection := flag.Bool("no-reflection", false, "disable server reflection (simulates hardened production servers; test -proto fallback)")
	flag.Parse()

	fds, err := lab.LoadFiles()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] loading lab protos: %v\n", err)
		os.Exit(1)
	}
	var opts []grpc.ServerOption
	if *tlsCert != "" || *tlsKey != "" {
		if *tlsCert == "" || *tlsKey == "" {
			fmt.Fprintln(os.Stderr, "[-] -tls-cert and -tls-key must be provided together")
			os.Exit(1)
		}
		creds, err := credentials.NewServerTLSFromFile(*tlsCert, *tlsKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] loading TLS material: %v\n", err)
			os.Exit(1)
		}
		opts = append(opts, grpc.Creds(creds))
	}

	var l *lab.Lab
	if *noReflection {
		l, err = lab.NewServerNoReflection(fds, opts...)
	} else {
		l, err = lab.NewServer(fds, opts...)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] building lab: %v\n", err)
		os.Exit(1)
	}

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] listen %s: %v\n", *addr, err)
		os.Exit(1)
	}

	reflectState := "enabled"
	if *noReflection {
		reflectState = "disabled"
	}
	fmt.Printf("[hacklab] grpc-hunter vulnerable lab listening on %s (reflection %s)\n", lis.Addr(), reflectState)
	fmt.Println("[hacklab] services: bank.v1.BankService, users.v1.UserService, events.v1.EventService")
	fmt.Println("[hacklab] tokens:  admin-token (admin), user-1001 (alice), user-1002 (bob)")
	fmt.Println("[hacklab] vulns:   GetBalance/TransferMoney (no auth), GetAccount (IDOR), LookupUser (enumeration + info leak),")
	fmt.Println("                   Subscribe/Publish (no auth on streams, no rate limit)")

	if err := l.Server.Serve(lis); err != nil {
		fmt.Fprintf(os.Stderr, "[-] serve: %v\n", err)
		os.Exit(1)
	}
}
