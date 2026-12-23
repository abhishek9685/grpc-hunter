package app

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/jhump/protoreflect/desc"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// AuthzOpts are the options for the authz subcommand.
type AuthzOpts struct {
	Method  string
	Body    string
	Tokens  []string
	Meta    []string
	JSONOut bool
}

// variantDef is one row of the auth matrix (a principal identity).
type variantDef struct {
	label string
	meta  map[string]string
}

// RunAuthz executes an authentication/authorization matrix against one unary
// method: the same request is sent unauthenticated and as each supplied
// principal, then responses are diffed to flag missing auth and IDOR.
func RunAuthz(c *Client, opts AuthzOpts) error {
	_, err := runAuthz(c, opts)
	return err
}

func runAuthz(c *Client, opts AuthzOpts) ([]out.Finding, error) {
	md, err := c.Res.FindMethod(opts.Method)
	if err != nil {
		return nil, err
	}
	if md.IsClientStreaming() || md.IsServerStreaming() {
		return nil, fmt.Errorf("authz supports unary methods only (got %s); use the stream command for streaming endpoints", MethodKind(md))
	}
	baseline, err := ParseKeyValue(opts.Meta)
	if err != nil {
		return nil, err
	}
	labels, tokenVals, err := ParseToken(opts.Tokens)
	if err != nil {
		return nil, err
	}
	in, err := c.BuildMessage(md.GetInputType(), opts.Body)
	if err != nil {
		return nil, err
	}

	variants := []variantDef{{label: "none", meta: AuthorizationMeta(baseline, "")}}
	for _, l := range labels {
		variants = append(variants, variantDef{label: l, meta: AuthorizationMeta(baseline, tokenVals[l])})
	}

	results := map[string]InvokeResult{}
	rows := [][]string{}
	for _, v := range variants {
		res := c.InvokeUnary(md, in, v.meta)
		results[v.label] = res
		respStr := ""
		if res.Response != nil {
			b, _ := json.Marshal(res.Response)
			respStr = Truncate(string(b), 60)
		}
		rows = append(rows, []string{v.label, res.Status, fmt.Sprintf("%.1fms", res.LatencyMs), respStr})
	}

	// In JSON mode stdout must carry only the JSON document, so all
	// human-readable progress output goes to stderr instead.
	human := os.Stdout
	if opts.JSONOut {
		human = os.Stderr
	}
	reqRaw, _ := json.Marshal(in)
	out.Info(human, "method: %s", md.GetFullyQualifiedName())
	out.Info(human, "request: %s", string(reqRaw))
	fmt.Fprintln(human)
	out.Table(human, []string{"VARIANT", "STATUS", "LATENCY", "RESPONSE"}, rows)

	findings := analyzeAuthz(md, variants, results)
	if opts.JSONOut {
		return findings, out.FindingsJSON(os.Stdout, findings)
	}
	out.PrintFindings(human, findings)
	return findings, nil
}

// analyzeAuthz diffs the matrix results and emits findings.
func analyzeAuthz(md *desc.MethodDescriptor, variants []variantDef, results map[string]InvokeResult) []out.Finding {
	var findings []out.Finding
	none := results["none"]

	// 1. Missing authentication: the unauthenticated call succeeded with data.
	if none.Status == "OK" && HasData(none.Response) {
		findings = append(findings, out.Finding{
			Severity: "HIGH",
			Type:     "MISSING_AUTH",
			Method:   md.GetFullyQualifiedName(),
			Detail:   "endpoint returns sensitive data without any authentication",
			Evidence: []string{fmt.Sprintf("none -> %s", responseJSON(none))},
		})
	} else if none.Status == "OK" {
		// 2. Auth gate returns an empty success instead of an auth error.
		for _, v := range variants {
			if v.label == "none" {
				continue
			}
			if r, ok := results[v.label]; ok && r.Status == "OK" && HasData(r.Response) {
				findings = append(findings, out.Finding{
					Severity: "LOW",
					Type:     "AUTH_RETURNS_EMPTY",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("unauthenticated call returns OK with empty data while principal %q receives data; server fails open", v.label),
					Evidence: []string{fmt.Sprintf("none -> %s", responseJSON(none))},
				})
				break
			}
		}
	}

	// 3. IDOR / broken object-level authorization: two distinct principals
	//    receive byte-identical non-empty data.
	labeled := []string{}
	for _, v := range variants {
		if v.label != "none" {
			labeled = append(labeled, v.label)
		}
	}
	sort.Strings(labeled)
	for i := 0; i < len(labeled); i++ {
		for j := i + 1; j < len(labeled); j++ {
			a, b := results[labeled[i]], results[labeled[j]]
			if a.Status != "OK" || b.Status != "OK" {
				continue
			}
			if !HasData(a.Response) || !HasData(b.Response) {
				continue
			}
			ca, err1 := Canonical(a.Response)
			cb, err2 := Canonical(b.Response)
			if err1 == nil && err2 == nil && ca == cb {
				findings = append(findings, out.Finding{
					Severity: "HIGH",
					Type:     "IDOR_SUSPECT",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("principals %q and %q received identical data; object ownership is not enforced", labeled[i], labeled[j]),
					Evidence: []string{
						fmt.Sprintf("%s -> %s", labeled[i], responseJSON(a)),
						fmt.Sprintf("%s -> %s", labeled[j], responseJSON(b)),
					},
				})
			}
		}
	}
	return findings
}

func responseJSON(r InvokeResult) string {
	b, err := json.Marshal(r.Response)
	if err != nil {
		return "{}"
	}
	return string(b)
}
