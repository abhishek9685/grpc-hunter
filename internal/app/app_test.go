package app

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/desc/protoparse"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

func TestHasData(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]any
		want bool
	}{
		{"nil", nil, false},
		{"empty", map[string]any{}, false},
		{"zero string", map[string]any{"a": ""}, false},
		{"zero number", map[string]any{"a": json.Number("0")}, false},
		{"zero string number", map[string]any{"a": "0"}, true}, // string "0" is non-empty
		{"false bool", map[string]any{"a": false}, false},
		{"true bool", map[string]any{"a": true}, true},
		{"non-zero number", map[string]any{"a": json.Number("42")}, true},
		{"non-empty string", map[string]any{"a": "x"}, true},
		{"nested empty", map[string]any{"a": map[string]any{}}, false},
		{"nested data", map[string]any{"a": map[string]any{"b": "x"}}, true},
		{"list of zeros", map[string]any{"a": []any{json.Number("0"), ""}}, false},
		{"list with data", map[string]any{"a": []any{json.Number("0"), "x"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasData(tc.in); got != tc.want {
				t.Fatalf("HasData(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestCanonicalDeterministic(t *testing.T) {
	m := map[string]any{"b": json.Number("1"), "a": "x"}
	c1, err := Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	if c1 != `{"a":"x","b":1}` {
		t.Fatalf("canonical = %q", c1)
	}
	// Large int64 must survive without float64 rounding.
	big := map[string]any{"v": json.Number("9223372036854775807")}
	c2, _ := Canonical(big)
	if !strings.Contains(c2, "9223372036854775807") {
		t.Fatalf("large int64 lost precision: %q", c2)
	}
}

func TestParseToken(t *testing.T) {
	labels, vals, err := ParseToken([]string{"alice=Bearer user-1001", "bob=Bearer user-1002"})
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) != 2 || labels[0] != "alice" || labels[1] != "bob" {
		t.Fatalf("labels = %v", labels)
	}
	if vals["alice"] != "Bearer user-1001" || vals["bob"] != "Bearer user-1002" {
		t.Fatalf("vals = %v", vals)
	}
	if _, _, err := ParseToken([]string{"noequals"}); err == nil {
		t.Fatal("expected error for token without '='")
	}
	if _, _, err := ParseToken([]string{"a=1", "a=2"}); err == nil {
		t.Fatal("expected error for duplicate label")
	}
}

func TestParseKeyValue(t *testing.T) {
	m, err := ParseKeyValue([]string{"x-api-key=abc", "tenant=7"})
	if err != nil {
		t.Fatal(err)
	}
	if m["x-api-key"] != "abc" || m["tenant"] != "7" {
		t.Fatalf("m = %v", m)
	}
	if _, err := ParseKeyValue([]string{"badpair"}); err == nil {
		t.Fatal("expected error for pair without '='")
	}
	if _, err := ParseKeyValue([]string{"=v"}); err == nil {
		t.Fatal("expected error for empty key")
	}
}

func TestSplitList(t *testing.T) {
	got := splitList("a, b ,,c")
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("got %v", got)
	}
	if len(splitList(" , ")) != 0 {
		t.Fatal("expected empty list")
	}
}

func TestTruncate(t *testing.T) {
	if Truncate("abc", 10) != "abc" {
		t.Fatal("short string should pass through")
	}
	if got := Truncate("abcdefghij", 5); got != "ab..." {
		t.Fatalf("got %q", got)
	}
}

// parseProtoString compiles inline proto source into a file descriptor.
func parseProtoString(t *testing.T, src string) *desc.FileDescriptor {
	t.Helper()
	p := protoparse.Parser{Accessor: protoparse.FileContentsFromMap(map[string]string{"t.proto": src})}
	fds, err := p.ParseFiles("t.proto")
	if err != nil {
		t.Fatalf("parse proto: %v", err)
	}
	return fds[0]
}

func TestParseFieldValue(t *testing.T) {
	fd := parseProtoString(t, `
syntax = "proto3";
package t;
enum Color { RED = 0; BLUE = 1; }
message M {
  string s = 1;
  int32 i32 = 2;
  int64 i64 = 3;
  uint64 u64 = 4;
  bool b = 5;
  double d = 6;
  bytes by = 7;
  Color c = 8;
}`)
	md := fd.FindMessage("t.M")
	cases := []struct {
		field string
		raw   string
		want  any
	}{
		{"s", "hello", "hello"},
		{"i32", "-42", int32(-42)},
		{"i64", "9000000000", int64(9000000000)},
		{"u64", "18446744073709551615", uint64(18446744073709551615)},
		{"b", "true", true},
		{"d", "1.5", 1.5},
		{"by", "QUFB", []byte("AAA")},
		{"c", "BLUE", int32(1)},
		{"c", "0", int32(0)},
	}
	for _, tc := range cases {
		f := md.FindFieldByName(tc.field)
		if f == nil {
			t.Fatalf("field %s not found", tc.field)
		}
		got, err := parseFieldValue(f, tc.raw)
		if err != nil {
			t.Fatalf("parseFieldValue(%s, %q): %v", tc.field, tc.raw, err)
		}
		if !jsonEqual(got, tc.want) {
			t.Fatalf("parseFieldValue(%s, %q) = %#v, want %#v", tc.field, tc.raw, got, tc.want)
		}
	}

	bad := []struct{ field, raw string }{
		{"i32", "notanumber"},
		{"b", "maybe"},
		{"c", "PURPLE"},
	}
	for _, tc := range bad {
		f := md.FindFieldByName(tc.field)
		if _, err := parseFieldValue(f, tc.raw); err == nil {
			t.Fatalf("expected error for %s=%q", tc.field, tc.raw)
		}
	}
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func TestFieldTypeString(t *testing.T) {
	fd := parseProtoString(t, `
syntax = "proto3";
package t;
enum E { A = 0; }
message Inner { int32 x = 1; }
message M {
  string s = 1;
  int64 i = 2;
  repeated string rs = 3;
  map<string, int64> m = 4;
  E e = 5;
  Inner inner = 6;
  repeated Inner ris = 7;
}`)
	md := fd.FindMessage("t.M")
	want := map[string]string{
		"s":     "string",
		"i":     "int64",
		"rs":    "repeated string",
		"m":     "map<string, int64>",
		"e":     "t.E",
		"inner": "t.Inner",
		"ris":   "repeated t.Inner",
	}
	for name, w := range want {
		f := md.FindFieldByName(name)
		if f == nil {
			t.Fatalf("field %s not found", name)
		}
		if got := fieldTypeString(f); got != w {
			t.Errorf("fieldTypeString(%s) = %q, want %q", name, got, w)
		}
	}
}

func TestBoundaryValues(t *testing.T) {
	fd := parseProtoString(t, `
syntax = "proto3";
package t;
enum E { A = 0; B = 1; }
message M {
  string s = 1;
  int64 i = 2;
  uint32 u = 3;
  bool b = 4;
  E e = 5;
}`)
	md := fd.FindMessage("t.M")
	if got := boundaryValues(md.FindFieldByName("s")); len(got) == 0 {
		t.Fatal("no string boundaries")
	}
	intVals := boundaryValues(md.FindFieldByName("i"))
	found := false
	for _, v := range intVals {
		if v == -1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("int64 boundaries missing -1: %v", intVals)
	}
	if got := boundaryValues(md.FindFieldByName("b")); len(got) != 2 {
		t.Fatalf("bool boundaries = %v", got)
	}
}

// --- analyzer unit tests ---------------------------------------------------

// testMethod returns a real method descriptor for analyzer tests.
func testMethod(t *testing.T, service, method string) *desc.MethodDescriptor {
	t.Helper()
	fd := parseProtoString(t, `
syntax = "proto3";
package t;
message Req { string id = 1; }
message Resp { string owner = 1; int64 balance = 2; }
service S { rpc Call(Req) returns (Resp); }
`)
	return fd.FindService(service).FindMethodByName(method)
}

func TestAnalyzeAuthzMissingAuth(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	findings := analyzeAuthz(md, []variantDef{
		{label: "none"},
		{label: "alice", meta: map[string]string{"authorization": "x"}},
	}, map[string]InvokeResult{
		"none":  {Status: "OK", Response: map[string]any{"balance": "42"}},
		"alice": {Status: "OK", Response: map[string]any{"balance": "42"}},
	})
	if !hasFinding(findings, "MISSING_AUTH", "HIGH") {
		t.Fatalf("expected MISSING_AUTH HIGH, got %v", findingTypes(findings))
	}
}

func TestAnalyzeAuthzIDOR(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	findings := analyzeAuthz(md, []variantDef{
		{label: "none"},
		{label: "alice", meta: map[string]string{"authorization": "a"}},
		{label: "bob", meta: map[string]string{"authorization": "b"}},
	}, map[string]InvokeResult{
		"none":  {Status: "Unauthenticated"},
		"alice": {Status: "OK", Response: map[string]any{"owner": "alice@example.com"}},
		"bob":   {Status: "OK", Response: map[string]any{"owner": "alice@example.com"}},
	})
	if !hasFinding(findings, "IDOR_SUSPECT", "HIGH") {
		t.Fatalf("expected IDOR_SUSPECT HIGH, got %v", findingTypes(findings))
	}
}

func TestAnalyzeAuthzSecure(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	findings := analyzeAuthz(md, []variantDef{
		{label: "none"},
		{label: "alice", meta: map[string]string{"authorization": "a"}},
		{label: "bob", meta: map[string]string{"authorization": "b"}},
	}, map[string]InvokeResult{
		"none":  {Status: "Unauthenticated"},
		"alice": {Status: "OK", Response: map[string]any{"owner": "alice@example.com"}},
		"bob":   {Status: "PermissionDenied"},
	})
	if hasFinding(findings, "MISSING_AUTH", "HIGH") || hasFinding(findings, "IDOR_SUSPECT", "HIGH") {
		t.Fatalf("secure endpoint produced HIGH findings: %v", findingTypes(findings))
	}
}

func TestAnalyzeAuthzEmptySuccess(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	findings := analyzeAuthz(md, []variantDef{
		{label: "none"},
		{label: "alice", meta: map[string]string{"authorization": "a"}},
	}, map[string]InvokeResult{
		"none":  {Status: "OK", Response: map[string]any{}},
		"alice": {Status: "OK", Response: map[string]any{"owner": "alice@example.com"}},
	})
	if !hasFinding(findings, "AUTH_RETURNS_EMPTY", "LOW") {
		t.Fatalf("expected AUTH_RETURNS_EMPTY LOW, got %v", findingTypes(findings))
	}
}

func TestAnalyzeOracle(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	rows := []oracleRow{
		{Value: "u-1001", Status: "OK", Message: `{"owner":"Alice"}`},
		{Value: "u-9999", Status: "NotFound", Message: "lookup failed: cache miss (host=redis-01.internal)"},
	}
	findings := analyzeOracle(md, "id", rows, map[string]bool{"OK": true, "NotFound": true}, false)
	if !hasFinding(findings, "ENUMERATION", "MEDIUM") {
		t.Fatalf("expected ENUMERATION, got %v", findingTypes(findings))
	}
	if !hasFinding(findings, "INFO_LEAK", "MEDIUM") {
		t.Fatalf("expected INFO_LEAK, got %v", findingTypes(findings))
	}
}

func TestAnalyzeFuzz(t *testing.T) {
	md := testMethod(t, "t.S", "Call")
	findings := analyzeFuzz(md,
		[]string{"amount=0: OK->InvalidArgument"},
		[]string{"amount=-1: Internal (panic)"},
		[]string{"id=AAAA: 150ms vs baseline 5ms"})
	if !hasFinding(findings, "STATUS_VARIANCE", "INFO") {
		t.Fatalf("expected STATUS_VARIANCE, got %v", findingTypes(findings))
	}
	if !hasFinding(findings, "SERVER_ERROR", "MEDIUM") {
		t.Fatalf("expected SERVER_ERROR, got %v", findingTypes(findings))
	}
	if !hasFinding(findings, "SLOW_PATH", "LOW") {
		t.Fatalf("expected SLOW_PATH, got %v", findingTypes(findings))
	}
}

func hasFinding(fs []out.Finding, typ, sev string) bool {
	for _, f := range fs {
		if f.Type == typ && f.Severity == sev {
			return true
		}
	}
	return false
}

func findingTypes(fs []out.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Severity+":"+f.Type)
	}
	return out
}
