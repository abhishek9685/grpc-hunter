package app

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jhump/protoreflect/desc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// FuzzOpts are the options for the fuzz subcommand.
type FuzzOpts struct {
	Method  string
	Body    string
	Meta    []string
	JSONOut bool
}

type fuzzRow struct {
	Field   string `json:"field"`
	Input   string `json:"input"`
	Status  string `json:"status"`
	Delta   string `json:"delta,omitempty"`
	Latency string `json:"latency"`
	Message string `json:"message,omitempty"`
}

// RunFuzz sends type-aware boundary payloads (one mutated field per request)
// against a unary method and diffs each result against a baseline call.
func RunFuzz(c *Client, opts FuzzOpts) error {
	_, _, err := runFuzz(c, opts)
	return err
}

func runFuzz(c *Client, opts FuzzOpts) ([]fuzzRow, []out.Finding, error) {
	md, err := c.Res.FindMethod(opts.Method)
	if err != nil {
		return nil, nil, err
	}
	if md.IsClientStreaming() || md.IsServerStreaming() {
		return nil, nil, fmt.Errorf("fuzz supports unary methods only (got %s)", MethodKind(md))
	}
	baselineMeta, err := ParseKeyValue(opts.Meta)
	if err != nil {
		return nil, nil, err
	}
	base, err := baseBodyMap(opts.Body)
	if err != nil {
		return nil, nil, err
	}

	baseIn, err := c.BuildMessage(md.GetInputType(), opts.Body)
	if err != nil {
		return nil, nil, err
	}
	baseRes := c.InvokeUnary(md, baseIn, baselineMeta)

	human := os.Stdout
	if opts.JSONOut {
		human = os.Stderr
	}
	out.Info(human, "method: %s", md.GetFullyQualifiedName())
	out.Info(human, "baseline: %s (%s, %.1fms)", baseRes.Status, Truncate(baseRes.Error, 40), baseRes.LatencyMs)
	fmt.Fprintln(human)

	rows := []fuzzRow{}
	var transitions []string
	serverErrs := []string{}
	slow := []string{}

	for _, f := range md.GetInputType().GetFields() {
		if f.IsRepeated() || f.IsMap() {
			continue
		}
		for _, v := range boundaryValues(f) {
			mutated := setField(base, f.GetName(), v)
			b, merr := json.Marshal(mutated)
			if merr != nil {
				continue
			}
			in, berr := c.BuildMessage(md.GetInputType(), string(b))
			row := fuzzRow{Field: f.GetName(), Input: formatValShort(v)}
			var res InvokeResult
			if berr != nil {
				res = InvokeResult{Status: "BAD_PAYLOAD", Error: berr.Error()}
			} else {
				res = c.InvokeUnary(md, in, baselineMeta)
			}
			row.Status = res.Status
			row.Latency = fmt.Sprintf("%.1fms", res.LatencyMs)
			row.Message = Truncate(res.Error, 80)
			if res.Status != baseRes.Status {
				row.Delta = fmt.Sprintf("%s->%s", baseRes.Status, res.Status)
				transitions = append(transitions, fmt.Sprintf("%s=%s: %s", f.GetName(), formatValShort(v), row.Delta))
			}
			if res.Status == codes.Internal.String() || res.Status == codes.Unknown.String() {
				serverErrs = append(serverErrs, fmt.Sprintf("%s=%s: %s (%s)", f.GetName(), formatValShort(v), res.Status, Truncate(res.Error, 60)))
			}
			if res.Latency > 2*baseRes.Latency && res.Latency > 100*time.Millisecond {
				slow = append(slow, fmt.Sprintf("%s=%s: %.1fms vs baseline %.1fms", f.GetName(), formatValShort(v), res.LatencyMs, baseRes.LatencyMs))
			}
			rows = append(rows, row)
		}
	}

	tableRows := [][]string{}
	for _, r := range rows {
		tableRows = append(tableRows, []string{r.Field, Truncate(r.Input, 40), r.Status, r.Delta, r.Latency})
	}
	out.Table(human, []string{"FIELD", "INPUT", "STATUS", "DELTA", "LATENCY"}, tableRows)

	findings := analyzeFuzz(md, transitions, serverErrs, slow)
	if opts.JSONOut {
		payload := struct {
			Method   string        `json:"method"`
			Baseline string        `json:"baseline_status"`
			Rows     []fuzzRow     `json:"rows"`
			Findings []out.Finding `json:"findings"`
		}{Method: md.GetFullyQualifiedName(), Baseline: baseRes.Status, Rows: rows, Findings: findings}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return rows, findings, enc.Encode(payload)
	}
	out.PrintFindings(human, findings)
	return rows, findings, nil
}

func analyzeFuzz(md *desc.MethodDescriptor, transitions, serverErrs, slow []string) []out.Finding {
	var findings []out.Finding
	if len(transitions) > 0 {
		findings = append(findings, out.Finding{
			Severity: "INFO",
			Type:     "STATUS_VARIANCE",
			Method:   md.GetFullyQualifiedName(),
			Detail:   fmt.Sprintf("%d input(s) changed the status code relative to baseline", len(transitions)),
			Evidence: out.Cap(transitions, 12),
		})
	}
	if len(serverErrs) > 0 {
		findings = append(findings, out.Finding{
			Severity: "MEDIUM",
			Type:     "SERVER_ERROR",
			Method:   md.GetFullyQualifiedName(),
			Detail:   "input triggered INTERNAL/UNKNOWN; server may be mishandling exceptional conditions",
			Evidence: out.Cap(serverErrs, 12),
		})
	}
	if len(slow) > 0 {
		findings = append(findings, out.Finding{
			Severity: "LOW",
			Type:     "SLOW_PATH",
			Method:   md.GetFullyQualifiedName(),
			Detail:   "input caused a latency spike (>2x baseline)",
			Evidence: out.Cap(slow, 12),
		})
	}
	return findings
}

// boundaryValues returns type-aware edge-case payloads for a field.
func boundaryValues(f *desc.FieldDescriptor) []any {
	switch f.GetType() {
	case descriptorpb.FieldDescriptorProto_TYPE_STRING:
		return []any{
			"", "A", strings.Repeat("A", 10000), "\x00", "\U0001F4A9\U0001F4A9\U0001F4A9",
			"../../../../etc/passwd", "%s%n%x", "<script>alert(1)</script>",
			"null", "true", "-1",
		}
	case descriptorpb.FieldDescriptorProto_TYPE_INT32, descriptorpb.FieldDescriptorProto_TYPE_SINT32, descriptorpb.FieldDescriptorProto_TYPE_SFIXED32:
		return []any{0, 1, -1, 2147483647, -2147483648}
	case descriptorpb.FieldDescriptorProto_TYPE_INT64, descriptorpb.FieldDescriptorProto_TYPE_SINT64, descriptorpb.FieldDescriptorProto_TYPE_SFIXED64:
		return []any{0, 1, -1, 9223372036854775807, -9223372036854775808}
	case descriptorpb.FieldDescriptorProto_TYPE_UINT32, descriptorpb.FieldDescriptorProto_TYPE_FIXED32:
		return []any{0, 1, 4294967295}
	case descriptorpb.FieldDescriptorProto_TYPE_UINT64, descriptorpb.FieldDescriptorProto_TYPE_FIXED64:
		return []any{uint64(0), uint64(1), uint64(18446744073709551615)}
	case descriptorpb.FieldDescriptorProto_TYPE_BOOL:
		return []any{true, false}
	case descriptorpb.FieldDescriptorProto_TYPE_FLOAT:
		return []any{float32(0), float32(-1.5), float32(3.4e38)}
	case descriptorpb.FieldDescriptorProto_TYPE_DOUBLE:
		return []any{0, -1.5, 1e308}
	case descriptorpb.FieldDescriptorProto_TYPE_BYTES:
		return []any{"", base64.StdEncoding.EncodeToString([]byte("AAAA"))}
	case descriptorpb.FieldDescriptorProto_TYPE_ENUM:
		return []any{0, 1, -1, 999999}
	case descriptorpb.FieldDescriptorProto_TYPE_MESSAGE:
		return []any{map[string]any{}}
	default:
		return []any{nil, ""}
	}
}

// formatVal renders a mutation value compactly for display.
func formatVal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

// formatValShort is formatVal with long string values cut (by rune) before
// JSON-quoting, so the result is always a complete, valid JSON literal.
func formatValShort(v any) string {
	if s, ok := v.(string); ok {
		if r := []rune(s); len(r) > 24 {
			return formatVal(string(r[:24]) + "...")
		}
	}
	return formatVal(v)
}
