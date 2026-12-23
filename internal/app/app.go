// Package app implements the grpc-hunter command logic. Each subcommand is a
// Run function operating on a shared Client that wraps the gRPC connection,
// the reflection resolver and the dynamic stub used for schema-driven calls.
package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/dynamic"
	"github.com/jhump/protoreflect/dynamic/grpcdynamic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/abhishek9685/grpc-hunter/internal/dial"
	"github.com/abhishek9685/grpc-hunter/internal/reflectx"
)

// GlobalOpts holds connection options shared by all subcommands.
type GlobalOpts struct {
	Addr       string
	Insecure   bool
	CAFile     string
	CertFile   string
	KeyFile    string
	ServerName string
	ProtoDir   string
	Timeout    time.Duration
	Verbose    bool
}

// Client is a live connection to the target plus all resolvers/stubs.
type Client struct {
	conn *grpc.ClientConn
	Res  *reflectx.Resolver
	opts GlobalOpts
	msgF *dynamic.MessageFactory
	stub grpcdynamic.Stub
}

// New connects to the target and prepares resolvers.
func New(opts GlobalOpts) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	cc, err := dial.Connect(dial.Options{
		Addr:       opts.Addr,
		Insecure:   opts.Insecure,
		CAFile:     opts.CAFile,
		CertFile:   opts.CertFile,
		KeyFile:    opts.KeyFile,
		ServerName: opts.ServerName,
		Timeout:    opts.Timeout,
		UserAgent:  "github.com/abhishek9685/grpc-hunter/" + dial.Version,
	})
	if err != nil {
		return nil, err
	}
	res, err := reflectx.NewResolver(cc, opts.ProtoDir, opts.Timeout)
	if err != nil {
		cc.Close()
		return nil, err
	}
	msgF := dynamic.NewMessageFactoryWithDefaults()
	return &Client{
		conn: cc,
		Res:  res,
		opts: opts,
		msgF: msgF,
		stub: grpcdynamic.NewStubWithMessageFactory(cc, msgF),
	}, nil
}

// Close releases all resources.
func (c *Client) Close() {
	if c.Res != nil {
		c.Res.Close()
	}
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

// ctx returns a context with the configured per-call timeout.
func (c *Client) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), c.opts.Timeout)
}

// InvokeResult captures the outcome of one RPC.
type InvokeResult struct {
	Method    string         `json:"method"`
	Status    string         `json:"status"`
	Code      int            `json:"code"`
	Error     string         `json:"error,omitempty"`
	Response  map[string]any `json:"response,omitempty"`
	Latency   time.Duration  `json:"-"`
	LatencyMs float64        `json:"latency_ms"`
	Messages  int            `json:"messages,omitempty"`
}

func newResult(m *desc.MethodDescriptor, start time.Time) InvokeResult {
	return InvokeResult{Method: m.GetFullyQualifiedName(), Latency: time.Since(start)}
}

// InvokeUnary performs a single unary RPC with optional metadata.
func (c *Client) InvokeUnary(m *desc.MethodDescriptor, in *dynamic.Message, meta map[string]string) InvokeResult {
	start := time.Now()
	ctx, cancel := c.ctx()
	defer cancel()
	if len(meta) > 0 {
		ctx = metadata.NewOutgoingContext(ctx, metadata.New(meta))
		if c.opts.Verbose {
			fmt.Fprintf(os.Stderr, "[v] metadata: %v\n", meta)
		}
	}
	resp, err := c.stub.InvokeRpc(ctx, m, in)
	res := newResult(m, start)
	res.LatencyMs = float64(res.Latency.Microseconds()) / 1000.0
	if err != nil {
		st, _ := status.FromError(err)
		res.Code = int(st.Code())
		res.Status = st.Code().String()
		res.Error = st.Message()
		return res
	}
	res.Code = int(codes.OK)
	res.Status = codes.OK.String()
	raw, merr := json.Marshal(resp)
	if merr != nil {
		res.Error = fmt.Sprintf("marshal response: %v", merr)
		return res
	}
	if parsed, derr := decodeJSON(raw); derr == nil {
		res.Response = parsed
	} else {
		res.Response = map[string]any{"_raw": string(raw)}
	}
	return res
}

// BuildMessage creates an input message from a JSON body (inline or @file).
func (c *Client) BuildMessage(md *desc.MessageDescriptor, body string) (*dynamic.Message, error) {
	msg := c.msgF.NewMessage(md).(*dynamic.Message)
	if body == "" {
		return msg, nil
	}
	raw, err := ReadBody(body)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, msg); err != nil {
		return nil, fmt.Errorf("invalid request body: %w", err)
	}
	return msg, nil
}

// ReadBody returns JSON bytes from an inline string or from a file when the
// value starts with '@'.
func ReadBody(body string) ([]byte, error) {
	if strings.HasPrefix(body, "@") {
		path := strings.TrimPrefix(body, "@")
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading body file %q: %w", path, err)
		}
		return b, nil
	}
	return []byte(body), nil
}

// ParseKeyValue parses repeatable "key=value" flags into a map.
func ParseKeyValue(pairs []string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("invalid key=value pair %q", p)
		}
		out[k] = v
	}
	return out, nil
}

// ParseToken parses repeatable "label=headerValue" flags, returning ordered
// labels and their authorization metadata values.
func ParseToken(pairs []string) ([]string, map[string]string, error) {
	labels := []string{}
	vals := map[string]string{}
	seen := map[string]bool{}
	for _, p := range pairs {
		label, v, ok := strings.Cut(p, "=")
		if !ok || label == "" || v == "" {
			return nil, nil, fmt.Errorf("invalid token %q: expected label=value (e.g. alice=Bearer user-1001)", p)
		}
		if seen[label] {
			return nil, nil, fmt.Errorf("duplicate token label %q", label)
		}
		seen[label] = true
		labels = append(labels, label)
		vals[label] = v
	}
	return labels, vals, nil
}

// AuthorizationMeta builds the metadata map for one auth variant.
func AuthorizationMeta(baseline map[string]string, token string) map[string]string {
	md := map[string]string{}
	for k, v := range baseline {
		md[k] = v
	}
	if token != "" {
		md["authorization"] = token
	}
	return md
}

// decodeJSON parses bytes with json.Number so large integers are not
// collapsed to float64.
func decodeJSON(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// HasData reports whether a decoded response contains any non-zero value.
func HasData(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, v := range m {
		if isNonZero(v) {
			return true
		}
	}
	return false
}

func isNonZero(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return t != ""
	case bool:
		return t
	case json.Number:
		return t.String() != "0"
	case float64:
		return t != 0
	case []any:
		for _, e := range t {
			if isNonZero(e) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, e := range t {
			if isNonZero(e) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// Canonical renders a decoded response deterministically (sorted keys,
// json.Number preserved) for byte-level equality comparison.
func Canonical(m map[string]any) (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// PrettyJSON indents compact JSON.
func PrettyJSON(b []byte) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return string(b)
	}
	return buf.String()
}

// MethodKind renders a human-readable RPC kind.
func MethodKind(m *desc.MethodDescriptor) string {
	switch {
	case m.IsClientStreaming() && m.IsServerStreaming():
		return "bidi-stream"
	case m.IsClientStreaming():
		return "client-stream"
	case m.IsServerStreaming():
		return "server-stream"
	default:
		return "unary"
	}
}

// Truncate shortens a string for table display.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
