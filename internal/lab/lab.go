// Package lab implements a deliberately vulnerable gRPC server ("hacklab")
// used to demonstrate grpc-hunter. It is built entirely with dynamic messages,
// so the .proto files in protos/ are the single source of truth and no protoc
// code generation is required.
package lab

import (
	"context"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"sort"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/desc/protoparse"
	"github.com/jhump/protoreflect/dynamic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	v1reflectiongrpc "google.golang.org/grpc/reflection/grpc_reflection_v1"
	v1alphareflectiongrpc "google.golang.org/grpc/reflection/grpc_reflection_v1alpha"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
)

//go:embed protos/*.proto
var protoFS embed.FS

// Lab is a running vulnerable gRPC server.
type Lab struct {
	Server *grpc.Server
	files  []*desc.FileDescriptor
	msgF   *dynamic.MessageFactory
}

// LoadFiles parses the embedded lab .proto files.
func LoadFiles() ([]*desc.FileDescriptor, error) {
	entries, err := fs.ReadDir(protoFS, "protos")
	if err != nil {
		return nil, fmt.Errorf("reading embedded protos: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, "protos/"+e.Name())
		}
	}
	sort.Strings(names)
	parser := protoparse.Parser{
		Accessor: func(filename string) (io.ReadCloser, error) {
			return protoFS.Open(filename)
		},
		IncludeSourceCodeInfo: true,
	}
	return parser.ParseFiles(names...)
}

// NewServer builds the vulnerable gRPC server with all services registered
// dynamically and reflection enabled. extraOpts are appended to the server
// options (e.g. grpc.Creds for TLS).
func NewServer(fds []*desc.FileDescriptor, extraOpts ...grpc.ServerOption) (*Lab, error) {
	return build(fds, true, extraOpts...)
}

// NewServerNoReflection builds the lab without registering server reflection,
// which mimics real production servers that disable reflection.
func NewServerNoReflection(fds []*desc.FileDescriptor, extraOpts ...grpc.ServerOption) (*Lab, error) {
	return build(fds, false, extraOpts...)
}

func build(fds []*desc.FileDescriptor, withReflection bool, extraOpts ...grpc.ServerOption) (*Lab, error) {
	msgF := dynamic.NewMessageFactoryWithDefaults()
	reg := newRegistry(msgF)

	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(64 * 1024 * 1024),
		grpc.MaxSendMsgSize(64 * 1024 * 1024),
	}
	opts = append(opts, extraOpts...)
	server := grpc.NewServer(opts...)
	l := &Lab{Server: server, files: fds, msgF: msgF}

	for _, fd := range fds {
		for _, svc := range fd.GetServices() {
			sd := &grpc.ServiceDesc{
				ServiceName: svc.GetFullyQualifiedName(),
				HandlerType: (*interface{})(nil),
				// grpc-go's reflection service expects the serialized
				// FileDescriptorProto as []byte (a string would be treated as
				// a filename to look up in the global registry).
				Metadata: mustMarshal(fd),
			}
			for _, m := range svc.GetMethods() {
				if m.IsClientStreaming() || m.IsServerStreaming() {
					sd.Streams = append(sd.Streams, grpc.StreamDesc{
						StreamName:    m.GetName(),
						Handler:       reg.streamHandler(m),
						ServerStreams: m.IsServerStreaming(),
						ClientStreams: m.IsClientStreaming(),
					})
					continue
				}
				sd.Methods = append(sd.Methods, grpc.MethodDesc{
					MethodName: m.GetName(),
					Handler:    reg.unaryHandler(m),
				})
			}
			server.RegisterService(sd, nil)
		}
	}
	if withReflection {
		dreg, err := descriptorRegistry(fds)
		if err != nil {
			return nil, err
		}
		// grpc-go's reflection server resolves symbols through a
		// DescriptorResolver (by default the process-global registry), so the
		// dynamically loaded descriptors must be supplied explicitly. A local
		// registry keeps the lab free of global state.
		ropts := reflection.ServerOptions{Services: server, DescriptorResolver: dreg}
		v1reflectiongrpc.RegisterServerReflectionServer(server, reflection.NewServerV1(ropts))
		v1alphareflectiongrpc.RegisterServerReflectionServer(server, reflection.NewServer(ropts))
	}
	return l, nil
}

// descriptorRegistry converts the dynamic file descriptors into a local
// protoregistry.Files for the reflection service.
func descriptorRegistry(fds []*desc.FileDescriptor) (*protoregistry.Files, error) {
	reg := new(protoregistry.Files)
	for _, fd := range fds {
		if err := registerFile(reg, fd); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

func registerFile(reg *protoregistry.Files, fd *desc.FileDescriptor) error {
	if _, err := reg.FindFileByPath(fd.GetName()); err == nil {
		return nil
	}
	for _, dep := range fd.GetDependencies() {
		if err := registerFile(reg, dep); err != nil {
			return err
		}
	}
	pfd, err := protodesc.NewFile(fd.AsFileDescriptorProto(), reg)
	if err != nil {
		return fmt.Errorf("building descriptor for %s: %w", fd.GetName(), err)
	}
	if err := reg.RegisterFile(pfd); err != nil {
		return fmt.Errorf("registering descriptor for %s: %w", fd.GetName(), err)
	}
	return nil
}

func mustMarshal(fd *desc.FileDescriptor) []byte {
	b, err := proto.Marshal(fd.AsFileDescriptorProto())
	if err != nil {
		panic(fmt.Sprintf("marshal file descriptor: %v", err))
	}
	return b
}

// registry dispatches RPCs to the hand-written vulnerable handlers.
type registry struct {
	msgF   *dynamic.MessageFactory
	unary  map[string]unaryFunc
	stream map[string]streamFunc
}

type unaryFunc func(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error)

type streamFunc func(ctx context.Context, m *desc.MethodDescriptor, stream grpc.ServerStream) error

func newRegistry(msgF *dynamic.MessageFactory) *registry {
	r := &registry{
		msgF:   msgF,
		unary:  map[string]unaryFunc{},
		stream: map[string]streamFunc{},
	}
	r.unary["bank.v1.BankService.GetBalance"] = hGetBalance
	r.unary["bank.v1.BankService.GetAccount"] = hGetAccount
	r.unary["bank.v1.BankService.GetAccountSecure"] = hGetAccountSecure
	r.unary["bank.v1.BankService.TransferMoney"] = hTransferMoney
	r.unary["users.v1.UserService.LookupUser"] = hLookupUser
	r.unary["users.v1.UserService.CreateUser"] = hCreateUser
	r.stream["events.v1.EventService.Subscribe"] = r.hSubscribe
	r.stream["events.v1.EventService.Publish"] = r.hPublish
	return r
}

func (r *registry) unaryHandler(m *desc.MethodDescriptor) grpc.MethodHandler {
	return func(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
		in := r.msgF.NewMessage(m.GetInputType())
		if err := dec(in); err != nil {
			return nil, fmt.Errorf("decode request: %w", err)
		}
		handler := func(ctx context.Context, req interface{}) (interface{}, error) {
			return r.dispatchUnary(ctx, m, req.(*dynamic.Message))
		}
		if interceptor == nil {
			return handler(ctx, in)
		}
		info := &grpc.UnaryServerInfo{Server: srv, FullMethod: m.GetFullyQualifiedName()}
		return interceptor(ctx, in, info, handler)
	}
}

func (r *registry) streamHandler(m *desc.MethodDescriptor) grpc.StreamHandler {
	return func(srv interface{}, stream grpc.ServerStream) error {
		return r.dispatchStream(stream.Context(), m, stream)
	}
}

func (r *registry) dispatchUnary(ctx context.Context, m *desc.MethodDescriptor, in *dynamic.Message) (*dynamic.Message, error) {
	h, ok := r.unary[m.GetFullyQualifiedName()]
	if !ok {
		return nil, fmt.Errorf("no handler registered for %s", m.GetFullyQualifiedName())
	}
	return h(ctx, in)
}

func (r *registry) dispatchStream(ctx context.Context, m *desc.MethodDescriptor, stream grpc.ServerStream) error {
	h, ok := r.stream[m.GetFullyQualifiedName()]
	if !ok {
		return fmt.Errorf("no handler registered for %s", m.GetFullyQualifiedName())
	}
	return h(ctx, m, stream)
}

// out builds an empty dynamic response message of the method's output type.
func (r *registry) out(m *desc.MethodDescriptor) *dynamic.Message {
	return r.msgF.NewMessage(m.GetOutputType()).(*dynamic.Message)
}
