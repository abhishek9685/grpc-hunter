package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/jhump/protoreflect/desc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// OracleOpts are the options for the oracle subcommand.
type OracleOpts struct {
	Method  string
	Field   string
	Values  string
	Token   string
	Body    string
	Meta    []string
	JSONOut bool
}

type oracleRow struct {
	Value   string `json:"value"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

// RunOracle varies one request field through a list of candidate values and
// diffs status codes and error messages to flag enumeration and info leaks.
func RunOracle(c *Client, opts OracleOpts) error {
	_, _, err := runOracle(c, opts)
	return err
}

func runOracle(c *Client, opts OracleOpts) ([]oracleRow, []out.Finding, error) {
	md, err := c.Res.FindMethod(opts.Method)
	if err != nil {
		return nil, nil, err
	}
	if md.IsClientStreaming() || md.IsServerStreaming() {
		return nil, nil, fmt.Errorf("oracle supports unary methods only (got %s)", MethodKind(md))
	}
	baseline, err := ParseKeyValue(opts.Meta)
	if err != nil {
		return nil, nil, err
	}
	f := md.GetInputType().FindFieldByName(opts.Field)
	if f == nil {
		return nil, nil, fmt.Errorf("field %q not found in request type %s", opts.Field, md.GetInputType().GetFullyQualifiedName())
	}
	values := splitList(opts.Values)
	if len(values) == 0 {
		return nil, nil, fmt.Errorf("no values supplied with -values")
	}
	base, err := baseBodyMap(opts.Body)
	if err != nil {
		return nil, nil, err
	}

	meta := AuthorizationMeta(baseline, opts.Token)
	rows := []oracleRow{}
	codesSeen := map[string]bool{}
	hasServerErr := false

	for _, raw := range values {
		v, perr := parseFieldValue(f, raw)
		if perr != nil {
			rows = append(rows, oracleRow{Value: raw, Status: "BAD_PAYLOAD", Message: perr.Error()})
			continue
		}
		bodyJSON, merr := json.Marshal(setField(base, opts.Field, v))
		if merr != nil {
			return nil, nil, fmt.Errorf("marshal mutated body: %w", merr)
		}
		in, berr := c.BuildMessage(md.GetInputType(), string(bodyJSON))
		if berr != nil {
			rows = append(rows, oracleRow{Value: raw, Status: "BAD_PAYLOAD", Message: berr.Error()})
			continue
		}
		res := c.InvokeUnary(md, in, meta)
		row := oracleRow{Value: raw, Status: res.Status, Message: res.Error}
		if res.Status == "OK" {
			b, _ := json.Marshal(res.Response)
			row.Message = Truncate(string(b), 80)
		}
		rows = append(rows, row)
		codesSeen[res.Status] = true
		if res.Status == codes.Internal.String() || res.Status == codes.Unknown.String() {
			hasServerErr = true
		}
	}

	human := os.Stdout
	if opts.JSONOut {
		human = os.Stderr
	}
	out.Info(human, "method: %s", md.GetFullyQualifiedName())
	out.Info(human, "field: %s  token: %q", opts.Field, opts.Token)
	fmt.Fprintln(human)
	tableRows := [][]string{}
	for _, r := range rows {
		tableRows = append(tableRows, []string{r.Value, r.Status, Truncate(r.Message, 80)})
	}
	out.Table(human, []string{"VALUE", "STATUS", "MESSAGE"}, tableRows)

	findings := analyzeOracle(md, opts.Field, rows, codesSeen, hasServerErr)
	if opts.JSONOut {
		payload := struct {
			Method   string        `json:"method"`
			Field    string        `json:"field"`
			Rows     []oracleRow   `json:"rows"`
			Findings []out.Finding `json:"findings"`
		}{Method: md.GetFullyQualifiedName(), Field: opts.Field, Rows: rows, Findings: findings}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return rows, findings, enc.Encode(payload)
	}
	out.PrintFindings(human, findings)
	return rows, findings, nil
}

// internalMarker matches error-message fragments that reveal server-side
// implementation details (hostnames, internal domains, DB tech, stack traces).
var internalMarker = regexp.MustCompile(`(?i)(host=|backend=|\.internal\b|\.local\b|\.corp\b|redis|memcached|mysql|postgres|mongo|jdbc|stack trace|stacktrace|goroutine|panic|exception|traceback|sqlstate|\.go:\d+|\.py", line|/usr/|/var/|/home/|/srv/|version=|debug=true|-prod\b)`)

func analyzeOracle(md *desc.MethodDescriptor, field string, rows []oracleRow, codesSeen map[string]bool, hasServerErr bool) []out.Finding {
	var findings []out.Finding

	if len(codesSeen) >= 2 {
		var evidence []string
		seen := map[string]bool{}
		for _, r := range rows {
			key := r.Status
			if !seen[key] {
				seen[key] = true
				evidence = append(evidence, fmt.Sprintf("value %q -> %s", r.Value, r.Status))
			}
		}
		findings = append(findings, out.Finding{
			Severity: "MEDIUM",
			Type:     "ENUMERATION",
			Method:   md.GetFullyQualifiedName(),
			Detail:   fmt.Sprintf("field %q produces %d distinct status codes; resource existence can be inferred", field, len(codesSeen)),
			Evidence: evidence,
		})
	}

	var leaked []string
	for _, r := range rows {
		if r.Status == "OK" || r.Status == "BAD_PAYLOAD" {
			continue
		}
		if internalMarker.MatchString(r.Message) {
			leaked = append(leaked, fmt.Sprintf("value %q -> %s: %q", r.Value, r.Status, Truncate(r.Message, 140)))
		}
	}
	if len(leaked) > 0 {
		findings = append(findings, out.Finding{
			Severity: "MEDIUM",
			Type:     "INFO_LEAK",
			Method:   md.GetFullyQualifiedName(),
			Detail:   fmt.Sprintf("error messages for field %q leak internal implementation details", field),
			Evidence: leaked,
		})
	}

	if hasServerErr {
		findings = append(findings, out.Finding{
			Severity: "MEDIUM",
			Type:     "SERVER_ERROR",
			Method:   md.GetFullyQualifiedName(),
			Detail:   "input triggered INTERNAL/UNKNOWN; server may be mishandling exceptional conditions",
		})
	}
	return findings
}

// splitList splits a comma-separated value list.
func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// baseBodyMap decodes the optional base body JSON into a map.
func baseBodyMap(body string) (map[string]any, error) {
	raw, err := ReadBody(body)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return m, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid body JSON: %w", err)
	}
	return m, nil
}

// setField returns a copy of base with one field overwritten.
func setField(base map[string]any, field string, v any) map[string]any {
	b, _ := json.Marshal(base)
	m, _ := decodeJSON(b)
	if m == nil {
		m = map[string]any{}
	}
	m[field] = v
	return m
}

// parseFieldValue converts a raw string into a Go value matching the field
// type, so oracle values are type-aware.
func parseFieldValue(f *desc.FieldDescriptor, raw string) (any, error) {
	switch f.GetType() {
	case descriptorpb.FieldDescriptorProto_TYPE_STRING:
		return raw, nil
	case descriptorpb.FieldDescriptorProto_TYPE_INT32, descriptorpb.FieldDescriptorProto_TYPE_SINT32, descriptorpb.FieldDescriptorProto_TYPE_SFIXED32:
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("expected int32, got %q", raw)
		}
		return int32(n), nil
	case descriptorpb.FieldDescriptorProto_TYPE_INT64, descriptorpb.FieldDescriptorProto_TYPE_SINT64, descriptorpb.FieldDescriptorProto_TYPE_SFIXED64:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("expected int64, got %q", raw)
		}
		return n, nil
	case descriptorpb.FieldDescriptorProto_TYPE_UINT32, descriptorpb.FieldDescriptorProto_TYPE_FIXED32:
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("expected uint32, got %q", raw)
		}
		return uint32(n), nil
	case descriptorpb.FieldDescriptorProto_TYPE_UINT64, descriptorpb.FieldDescriptorProto_TYPE_FIXED64:
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("expected uint64, got %q", raw)
		}
		return n, nil
	case descriptorpb.FieldDescriptorProto_TYPE_BOOL:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("expected bool, got %q", raw)
		}
		return b, nil
	case descriptorpb.FieldDescriptorProto_TYPE_FLOAT:
		n, err := strconv.ParseFloat(raw, 32)
		if err != nil {
			return nil, fmt.Errorf("expected float, got %q", raw)
		}
		return float32(n), nil
	case descriptorpb.FieldDescriptorProto_TYPE_DOUBLE:
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("expected double, got %q", raw)
		}
		return n, nil
	case descriptorpb.FieldDescriptorProto_TYPE_BYTES:
		if b, err := base64.StdEncoding.DecodeString(raw); err == nil {
			return b, nil
		}
		return []byte(raw), nil
	case descriptorpb.FieldDescriptorProto_TYPE_ENUM:
		if n, err := strconv.ParseInt(raw, 10, 32); err == nil {
			return int32(n), nil
		}
		ev := f.GetEnumType().FindValueByName(raw)
		if ev == nil {
			return nil, fmt.Errorf("enum %s has no value %q", f.GetEnumType().GetFullyQualifiedName(), raw)
		}
		return ev.GetNumber(), nil
	case descriptorpb.FieldDescriptorProto_TYPE_MESSAGE:
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return nil, fmt.Errorf("expected JSON object for message field, got %q: %v", raw, err)
		}
		return m, nil
	default:
		return nil, fmt.Errorf("unsupported field type %v", f.GetType())
	}
}
