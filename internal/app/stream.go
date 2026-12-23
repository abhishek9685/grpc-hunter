package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/jhump/protoreflect/desc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// StreamOpts are the options for the stream subcommand.
type StreamOpts struct {
	Method   string
	Body     string
	Token    string
	Meta     []string
	Messages int
	JSONOut  bool
}

type streamRow struct {
	Method   string `json:"method"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Note     string `json:"note,omitempty"`
	Sent     int    `json:"sent,omitempty"`
	Received int    `json:"received,omitempty"`
}

type floodResult struct {
	Status   string
	Error    string
	Sent     int
	Accepted int
	Received int
}

// RunStream tests streaming endpoints: unauthenticated access and
// missing rate limiting on client-streaming endpoints.
func RunStream(c *Client, opts StreamOpts) error {
	_, _, err := runStream(c, opts)
	return err
}

func runStream(c *Client, opts StreamOpts) ([]streamRow, []out.Finding, error) {
	baseline, err := ParseKeyValue(opts.Meta)
	if err != nil {
		return nil, nil, err
	}
	var methods []*desc.MethodDescriptor
	if opts.Method != "" {
		md, err := c.Res.FindMethod(opts.Method)
		if err != nil {
			return nil, nil, err
		}
		if !md.IsClientStreaming() && !md.IsServerStreaming() {
			return nil, nil, fmt.Errorf("%s is unary; use authz or call instead", md.GetFullyQualifiedName())
		}
		methods = []*desc.MethodDescriptor{md}
	} else {
		svcs, err := c.Res.ListServices()
		if err != nil {
			return nil, nil, err
		}
		for _, svc := range svcs {
			for _, m := range svc.GetMethods() {
				if m.IsClientStreaming() || m.IsServerStreaming() {
					methods = append(methods, m)
				}
			}
		}
		if len(methods) == 0 {
			return nil, nil, fmt.Errorf("no streaming methods found")
		}
	}

	floodN := opts.Messages
	if floodN <= 0 {
		floodN = 1000
	}
	meta := AuthorizationMeta(baseline, opts.Token)

	rows := []streamRow{}
	var findings []out.Finding
	for _, md := range methods {
		var res floodResult
		note := ""
		switch {
		case md.IsServerStreaming() && !md.IsClientStreaming():
			req, berr := c.BuildMessage(md.GetInputType(), opts.Body)
			if berr != nil {
				return nil, nil, berr
			}
			cr := c.invokeServerStream(md, req, meta, c.opts.Timeout)
			res = floodResult{Status: cr.Status, Error: cr.Error, Received: len(cr.Messages)}
			if opts.Token == "" && cr.Status == "OK" && len(cr.Messages) > 0 {
				findings = append(findings, out.Finding{
					Severity: "HIGH",
					Type:     "MISSING_AUTH_STREAM",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("server-streaming endpoint delivered %d message(s) without authentication", len(cr.Messages)),
					Evidence: []string{"no metadata sent; stream delivered data"},
				})
				note = "unauthenticated stream delivered data"
			} else if opts.Token == "" && cr.Status != "OK" {
				note = fmt.Sprintf("auth enforced: %s", cr.Status)
			}
		case md.IsClientStreaming() && !md.IsServerStreaming():
			res = c.floodClientStream(md, opts.Body, meta, floodN)
			if opts.Token == "" && res.Status == "OK" && res.Accepted > 0 {
				findings = append(findings, out.Finding{
					Severity: "HIGH",
					Type:     "MISSING_AUTH_STREAM",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("client-streaming endpoint accepted %d message(s) without authentication", res.Accepted),
					Evidence: []string{"no metadata sent; server accepted the stream"},
				})
				note = "unauthenticated stream accepted"
			}
			if res.Status == "OK" && res.Sent > 0 && res.Accepted == res.Sent && res.Sent >= floodN {
				findings = append(findings, out.Finding{
					Severity: "MEDIUM",
					Type:     "NO_RATE_LIMIT",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("server accepted %d messages in one stream without throttling", res.Sent),
					Evidence: []string{fmt.Sprintf("sent %d, accepted %d, no RESOURCE_EXHAUSTED", res.Sent, res.Accepted)},
				})
				note = "no rate limiting"
			} else if res.Status == codes.ResourceExhausted.String() {
				note = "rate limit enforced"
			}
		default: // bidi
			res = c.floodBidi(md, opts.Body, meta, floodN)
			if opts.Token == "" && res.Status == "OK" && res.Sent > 0 {
				findings = append(findings, out.Finding{
					Severity: "HIGH",
					Type:     "MISSING_AUTH_STREAM",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("bidi-streaming endpoint exchanged %d message(s) without authentication", res.Sent),
					Evidence: []string{"no metadata sent; server accepted the stream"},
				})
				note = "unauthenticated stream accepted"
			}
			if res.Status == "OK" && res.Sent >= floodN {
				findings = append(findings, out.Finding{
					Severity: "MEDIUM",
					Type:     "NO_RATE_LIMIT",
					Method:   md.GetFullyQualifiedName(),
					Detail:   fmt.Sprintf("server accepted %d messages in one stream without throttling", res.Sent),
					Evidence: []string{fmt.Sprintf("sent %d without RESOURCE_EXHAUSTED", res.Sent)},
				})
				note = "no rate limiting"
			}
		}
		rows = append(rows, streamRow{
			Method:   md.GetFullyQualifiedName(),
			Type:     MethodKind(md),
			Status:   res.Status,
			Note:     note,
			Sent:     res.Sent,
			Received: res.Received,
		})
	}

	human := os.Stdout
	if opts.JSONOut {
		human = os.Stderr
	}
	out.Info(human, "token: %q  flood size: %d", opts.Token, floodN)
	fmt.Fprintln(human)
	tableRows := [][]string{}
	for _, r := range rows {
		note := r.Note
		if note == "" {
			note = "-"
		}
		tableRows = append(tableRows, []string{r.Method, r.Type, r.Status, fmt.Sprintf("sent=%d recv=%d", r.Sent, r.Received), note})
	}
	out.Table(human, []string{"METHOD", "TYPE", "STATUS", "COUNTS", "NOTE"}, tableRows)

	if opts.JSONOut {
		payload := struct {
			Rows     []streamRow   `json:"rows"`
			Findings []out.Finding `json:"findings"`
		}{Rows: rows, Findings: findings}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return rows, findings, enc.Encode(payload)
	}
	out.PrintFindings(human, findings)
	return rows, findings, nil
}

// floodClientStream sends one request message then floods n-1 copies and
// closes the stream, reporting how many the server accepted.
func (c *Client) floodClientStream(md *desc.MethodDescriptor, body string, meta map[string]string, n int) floodResult {
	ctx, cancel := context.WithTimeout(context.Background(), c.opts.Timeout)
	defer cancel()
	if len(meta) > 0 {
		ctx = metadata.NewOutgoingContext(ctx, metadata.New(meta))
	}
	in, err := c.BuildMessage(md.GetInputType(), body)
	if err != nil {
		return floodResult{Status: "BAD_PAYLOAD", Error: err.Error()}
	}
	stream, err := c.stub.InvokeRpcClientStream(ctx, md)
	if err != nil {
		st, _ := status.FromError(err)
		return floodResult{Status: st.Code().String(), Error: st.Message()}
	}
	res := floodResult{}
	for i := 0; i < n; i++ {
		if err := stream.SendMsg(in); err != nil {
			st, _ := status.FromError(err)
			res.Status = st.Code().String()
			res.Error = st.Message()
			return res
		}
		res.Sent++
	}
	resp, err := stream.CloseAndReceive()
	if err != nil {
		st, _ := status.FromError(err)
		res.Status = st.Code().String()
		res.Error = st.Message()
		return res
	}
	res.Status = "OK"
	if parsed, derr := decodeJSON(mustJSON(resp)); derr == nil {
		if acc, ok := parsed["accepted"]; ok {
			switch v := acc.(type) {
			case json.Number:
				n64, _ := v.Int64()
				res.Accepted = int(n64)
			case float64:
				res.Accepted = int(v)
			}
		}
	}
	return res
}

// floodBidi sends n messages, half-closes, then drains responses.
func (c *Client) floodBidi(md *desc.MethodDescriptor, body string, meta map[string]string, n int) floodResult {
	ctx, cancel := context.WithTimeout(context.Background(), c.opts.Timeout)
	defer cancel()
	if len(meta) > 0 {
		ctx = metadata.NewOutgoingContext(ctx, metadata.New(meta))
	}
	in, err := c.BuildMessage(md.GetInputType(), body)
	if err != nil {
		return floodResult{Status: "BAD_PAYLOAD", Error: err.Error()}
	}
	stream, err := c.stub.InvokeRpcBidiStream(ctx, md)
	if err != nil {
		st, _ := status.FromError(err)
		return floodResult{Status: st.Code().String(), Error: st.Message()}
	}
	res := floodResult{}
	for i := 0; i < n; i++ {
		if err := stream.SendMsg(in); err != nil {
			st, _ := status.FromError(err)
			res.Status = st.Code().String()
			res.Error = st.Message()
			return res
		}
		res.Sent++
	}
	if err := stream.CloseSend(); err != nil {
		st, _ := status.FromError(err)
		res.Status = st.Code().String()
		res.Error = st.Message()
		return res
	}
	for {
		_, err := stream.RecvMsg()
		if err == io.EOF {
			break
		}
		if err != nil {
			st, _ := status.FromError(err)
			res.Status = st.Code().String()
			res.Error = st.Message()
			return res
		}
		res.Received++
	}
	res.Status = "OK"
	return res
}

func mustJSON(msg interface{}) []byte {
	b, err := json.Marshal(msg)
	if err != nil {
		return []byte("{}")
	}
	return b
}
