package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/dynamic"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// CallOpts are the options for the call subcommand.
type CallOpts struct {
	Method  string
	Body    string
	Meta    []string
	JSONOut bool
}

type callResult struct {
	Method   string           `json:"method"`
	Status   string           `json:"status"`
	Error    string           `json:"error,omitempty"`
	Messages []map[string]any `json:"messages,omitempty"`
	Response map[string]any   `json:"response,omitempty"`
}

// RunCall invokes a single method with a JSON body and prints the response.
func RunCall(c *Client, opts CallOpts) error {
	md, err := c.Res.FindMethod(opts.Method)
	if err != nil {
		return err
	}
	meta, err := ParseKeyValue(opts.Meta)
	if err != nil {
		return err
	}
	res, err := c.invoke(md, opts.Body, meta, c.opts.Timeout)
	if err != nil {
		return err
	}
	if opts.JSONOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	if res.Status != "OK" {
		out.Warn(os.Stdout, "%s -> %s: %s", md.GetFullyQualifiedName(), res.Status, res.Error)
		return nil
	}
	if md.IsClientStreaming() || md.IsServerStreaming() {
		fmt.Printf("%s (%d message(s), %s):\n", md.GetFullyQualifiedName(), len(res.Messages), res.Status)
		for _, msg := range res.Messages {
			b, _ := json.MarshalIndent(msg, "", "  ")
			fmt.Println(string(b))
		}
		if res.Response != nil && len(res.Response) > 0 {
			b, _ := json.MarshalIndent(res.Response, "", "  ")
			fmt.Println(string(b))
		}
		return nil
	}
	b, _ := json.MarshalIndent(res.Response, "", "  ")
	fmt.Println(string(b))
	return nil
}

// invoke runs any RPC kind: unary, server-stream, client-stream or bidi.
func (c *Client) invoke(md *desc.MethodDescriptor, body string, meta map[string]string, timeout time.Duration) (callResult, error) {
	in, err := c.BuildMessage(md.GetInputType(), body)
	if err != nil {
		return callResult{}, err
	}
	switch {
	case md.IsClientStreaming() && md.IsServerStreaming():
		return c.invokeBidi(md, in, meta, timeout), nil
	case md.IsClientStreaming():
		return c.invokeClientStream(md, in, meta, timeout), nil
	case md.IsServerStreaming():
		return c.invokeServerStream(md, in, meta, timeout), nil
	default:
		res := c.InvokeUnary(md, in, meta)
		return callResult{
			Method:   res.Method,
			Status:   res.Status,
			Error:    res.Error,
			Response: res.Response,
		}, nil
	}
}

func (c *Client) outboundCtx(meta map[string]string, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if len(meta) > 0 {
		ctx = metadata.NewOutgoingContext(ctx, metadata.New(meta))
	}
	return ctx, cancel
}

func (c *Client) invokeServerStream(md *desc.MethodDescriptor, in *dynamic.Message, meta map[string]string, timeout time.Duration) callResult {
	ctx, cancel := c.outboundCtx(meta, timeout)
	defer cancel()
	stream, err := c.stub.InvokeRpcServerStream(ctx, md, in)
	if err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	res := callResult{Method: md.GetFullyQualifiedName(), Status: "OK"}
	for {
		msg, err := stream.RecvMsg()
		if err == io.EOF {
			break
		}
		if err != nil {
			st, _ := status.FromError(err)
			res.Status = st.Code().String()
			res.Error = st.Message()
			break
		}
		raw, merr := json.Marshal(msg)
		if merr != nil {
			res.Status = "INTERNAL"
			res.Error = fmt.Sprintf("marshal response: %v", merr)
			break
		}
		if parsed, derr := decodeJSON(raw); derr == nil {
			res.Messages = append(res.Messages, parsed)
		}
	}
	return res
}

func (c *Client) invokeClientStream(md *desc.MethodDescriptor, in *dynamic.Message, meta map[string]string, timeout time.Duration) callResult {
	ctx, cancel := c.outboundCtx(meta, timeout)
	defer cancel()
	stream, err := c.stub.InvokeRpcClientStream(ctx, md)
	if err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	if err := stream.SendMsg(in); err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	resp, err := stream.CloseAndReceive()
	if err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	raw, _ := json.Marshal(resp)
	res := callResult{Method: md.GetFullyQualifiedName(), Status: "OK"}
	if parsed, derr := decodeJSON(raw); derr == nil {
		res.Response = parsed
	}
	return res
}

func (c *Client) invokeBidi(md *desc.MethodDescriptor, in *dynamic.Message, meta map[string]string, timeout time.Duration) callResult {
	ctx, cancel := c.outboundCtx(meta, timeout)
	defer cancel()
	stream, err := c.stub.InvokeRpcBidiStream(ctx, md)
	if err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	if err := stream.SendMsg(in); err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	if err := stream.CloseSend(); err != nil {
		st, _ := status.FromError(err)
		return callResult{Method: md.GetFullyQualifiedName(), Status: st.Code().String(), Error: st.Message()}
	}
	res := callResult{Method: md.GetFullyQualifiedName(), Status: "OK"}
	for {
		msg, err := stream.RecvMsg()
		if err == io.EOF {
			break
		}
		if err != nil {
			st, _ := status.FromError(err)
			res.Status = st.Code().String()
			res.Error = st.Message()
			break
		}
		raw, _ := json.Marshal(msg)
		if parsed, derr := decodeJSON(raw); derr == nil {
			res.Messages = append(res.Messages, parsed)
		}
	}
	return res
}
