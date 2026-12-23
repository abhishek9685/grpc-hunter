// Package reflectx resolves gRPC services and methods against a target using
// server reflection, with an optional fallback to locally supplied .proto
// files when reflection is disabled on the server.
package reflectx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/desc/protoparse"
	"github.com/jhump/protoreflect/grpcreflect"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Resolver resolves services/methods from reflection and/or local protos.
type Resolver struct {
	conn      *grpc.ClientConn
	refl      *grpcreflect.Client
	reflErr   error // error from the first reflection attempt, if any
	localFDs  []*desc.FileDescriptor
	timeout   time.Duration
	reflectOK bool
}

// NewResolver creates a resolver bound to a live connection. It probes
// reflection once with a bounded deadline so callers can distinguish
// "reflection disabled" from network errors. The live reflection client is
// created with a long-lived context because grpcreflect binds the RPC
// context for the client's entire lifetime.
func NewResolver(cc *grpc.ClientConn, protoDir string, timeout time.Duration) (*Resolver, error) {
	r := &Resolver{conn: cc, timeout: timeout}
	if protoDir != "" {
		fds, err := parseProtoDir(protoDir)
		if err != nil {
			return nil, err
		}
		r.localFDs = fds
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), minDur(timeout, 5*time.Second))
	probe := grpcreflect.NewClientAuto(probeCtx, cc)
	_, err := probe.ListServices()
	probe.Reset()
	cancel()
	if err != nil {
		r.reflErr = err
		return r, nil
	}
	r.refl = grpcreflect.NewClientAuto(context.Background(), cc)
	r.reflectOK = true
	return r, nil
}

// Close releases the reflection client.
func (r *Resolver) Close() {
	if r.refl != nil {
		r.refl.Reset()
	}
}

// ReflectionError returns the probe error, nil if reflection works.
func (r *Resolver) ReflectionError() error { return r.reflErr }

// ReflectionEnabled reports whether server reflection is available.
func (r *Resolver) ReflectionEnabled() bool { return r.reflectOK }

// isUnimplemented reports whether err indicates reflection is not enabled.
func isUnimplemented(err error) bool {
	if err == nil {
		return false
	}
	switch status.Code(err) {
	case codes.Unimplemented, codes.NotFound, codes.Unknown:
		return true
	}
	return false
}

// ListServices returns all services visible via reflection.
func (r *Resolver) ListServices() ([]*desc.ServiceDescriptor, error) {
	if r.reflectOK && r.refl != nil {
		names, err := r.refl.ListServices()
		if err != nil {
			return nil, fmt.Errorf("reflection ListServices: %w", err)
		}
		var svcs []*desc.ServiceDescriptor
		for _, name := range names {
			if strings.HasPrefix(name, "grpc.reflection.") {
				continue // skip the reflection service itself
			}
			sd, err := r.refl.ResolveService(name)
			if err != nil {
				return nil, fmt.Errorf("resolving service %q: %w", name, err)
			}
			svcs = append(svcs, sd)
		}
		sort.Slice(svcs, func(i, j int) bool { return svcs[i].GetFullyQualifiedName() < svcs[j].GetFullyQualifiedName() })
		return svcs, nil
	}
	if len(r.localFDs) == 0 {
		if r.reflErr != nil && isUnimplemented(r.reflErr) {
			return nil, fmt.Errorf("server reflection is not enabled on target; provide .proto files with -proto <dir>")
		}
		return nil, fmt.Errorf("no service source available: reflection error: %v", r.reflErr)
	}
	var svcs []*desc.ServiceDescriptor
	for _, fd := range r.localFDs {
		svcs = append(svcs, fd.GetServices()...)
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].GetFullyQualifiedName() < svcs[j].GetFullyQualifiedName() })
	return svcs, nil
}

// FindMethod resolves a method symbol such as "bank.v1.BankService.GetBalance"
// or "/bank.v1.BankService.GetBalance" (grpcurl-style, with or without slash).
func (r *Resolver) FindMethod(symbol string) (*desc.MethodDescriptor, error) {
	symbol = strings.TrimPrefix(symbol, "/")
	idx := strings.LastIndex(symbol, ".")
	if idx < 0 {
		return nil, fmt.Errorf("invalid method %q: expected service.Method", symbol)
	}
	svcName := symbol[:idx]
	methodName := symbol[idx+1:]

	var svc *desc.ServiceDescriptor
	if r.reflectOK && r.refl != nil {
		resolved, err := r.refl.ResolveService(svcName)
		if err == nil {
			svc = resolved
		} else if !isUnimplemented(err) {
			return nil, fmt.Errorf("resolving service %q: %w", svcName, err)
		}
	}
	if svc == nil {
		for _, fd := range r.localFDs {
			if s := fd.FindService(svcName); s != nil {
				svc = s
				break
			}
		}
	}
	if svc == nil {
		return nil, fmt.Errorf("service %q not found (reflection enabled: %v, local protos: %d)", svcName, r.reflectOK, len(r.localFDs))
	}
	m := svc.FindMethodByName(methodName)
	if m == nil {
		return nil, fmt.Errorf("method %q not found on service %q", methodName, svcName)
	}
	return m, nil
}

// FindService resolves a single service by fully-qualified name.
func (r *Resolver) FindService(name string) (*desc.ServiceDescriptor, error) {
	if r.reflectOK && r.refl != nil {
		sd, err := r.refl.ResolveService(name)
		if err == nil {
			return sd, nil
		} else if !isUnimplemented(err) {
			return nil, fmt.Errorf("resolving service %q: %w", name, err)
		}
	}
	for _, fd := range r.localFDs {
		if s := fd.FindService(name); s != nil {
			return s, nil
		}
	}
	return nil, fmt.Errorf("service %q not found", name)
}

// parseProtoDir compiles every .proto file in dir (non-recursive).
func parseProtoDir(dir string) ([]*desc.FileDescriptor, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading proto dir %q: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".proto") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no .proto files found in %q", dir)
	}
	sort.Strings(names)
	parser := protoparse.Parser{
		ImportPaths:           []string{dir},
		InferImportPaths:      true,
		IncludeSourceCodeInfo: true,
	}
	fds, err := parser.ParseFiles(names...)
	if err != nil {
		return nil, fmt.Errorf("parsing proto files in %q: %w", dir, err)
	}
	return fds, nil
}

// ImportPathToFile converts an import path back to an OS path, used only for
// error messages.
func ImportPathToFile(dir, importPath string) string {
	return filepath.Join(dir, filepath.FromSlash(importPath))
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
