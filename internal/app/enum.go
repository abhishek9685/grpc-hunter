package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jhump/protoreflect/desc"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/abhishek9685/grpc-hunter/internal/out"
)

// EnumOpts are the options for the enum subcommand.
type EnumOpts struct {
	JSONOut bool
}

type enumEntry struct {
	Service  string `json:"service"`
	Method   string `json:"method"`
	Type     string `json:"type"`
	Request  string `json:"request"`
	Response string `json:"response"`
}

// RunEnum lists every service and method reachable on the target.
func RunEnum(c *Client, opts EnumOpts) error {
	svcs, err := c.Res.ListServices()
	if err != nil {
		return err
	}
	if len(svcs) == 0 {
		return fmt.Errorf("no services discovered")
	}
	entries := []enumEntry{}
	rows := [][]string{}
	var totalUnary, totalStream int
	for _, svc := range svcs {
		for _, m := range svc.GetMethods() {
			e := enumEntry{
				Service:  svc.GetFullyQualifiedName(),
				Method:   m.GetName(),
				Type:     MethodKind(m),
				Request:  m.GetInputType().GetFullyQualifiedName(),
				Response: m.GetOutputType().GetFullyQualifiedName(),
			}
			entries = append(entries, e)
			rows = append(rows, []string{e.Service, e.Method, e.Type, e.Request, e.Response})
			if m.IsClientStreaming() || m.IsServerStreaming() {
				totalStream++
			} else {
				totalUnary++
			}
		}
	}
	if opts.JSONOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	out.Table(os.Stdout, []string{"SERVICE", "METHOD", "TYPE", "REQUEST", "RESPONSE"}, rows)
	fmt.Println()
	out.Info(os.Stdout, "discovered %d services, %d methods (%d unary, %d streaming)", len(svcs), len(entries), totalUnary, totalStream)
	return nil
}

// DescribeOpts are the options for the describe subcommand.
type DescribeOpts struct {
	Service string
	Method  string
	JSONOut bool
}

type fieldDesc struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Number int    `json:"number"`
	Kind   string `json:"kind,omitempty"`
}

type methodDesc struct {
	Service  string      `json:"service"`
	Method   string      `json:"method"`
	Type     string      `json:"type"`
	Request  []fieldDesc `json:"request_fields"`
	Response []fieldDesc `json:"response_fields"`
}

// RunDescribe prints the request/response schemas of a service's methods.
func RunDescribe(c *Client, opts DescribeOpts) error {
	svc, err := c.Res.FindService(opts.Service)
	if err != nil {
		return err
	}
	methods := svc.GetMethods()
	if opts.Method != "" {
		var found *desc.MethodDescriptor
		for _, m := range methods {
			if m.GetName() == opts.Method {
				found = m
				break
			}
		}
		if found == nil {
			return fmt.Errorf("method %q not found on service %q", opts.Method, opts.Service)
		}
		methods = []*desc.MethodDescriptor{found}
	}

	descs := []methodDesc{}
	for _, m := range methods {
		d := methodDesc{
			Service:  svc.GetFullyQualifiedName(),
			Method:   m.GetName(),
			Type:     MethodKind(m),
			Request:  describeMessage(m.GetInputType()),
			Response: describeMessage(m.GetOutputType()),
		}
		descs = append(descs, d)

		if !opts.JSONOut {
			fmt.Printf("\n%s.%s (%s)\n", svc.GetFullyQualifiedName(), m.GetName(), MethodKind(m))
			out.Table(os.Stdout, []string{"DIR", "FIELD", "TYPE", "#"}, messageRows("in", d.Request))
			if len(d.Request) == 0 {
				fmt.Println("  (empty request)")
			}
			out.Table(os.Stdout, []string{"DIR", "FIELD", "TYPE", "#"}, messageRows("out", d.Response))
			if len(d.Response) == 0 {
				fmt.Println("  (empty response)")
			}
		}
	}
	if opts.JSONOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(descs)
	}
	return nil
}

func describeMessage(md *desc.MessageDescriptor) []fieldDesc {
	fields := []fieldDesc{}
	for _, f := range md.GetFields() {
		fd := fieldDesc{
			Name:   f.GetName(),
			Type:   fieldTypeString(f),
			Number: int(f.GetNumber()),
		}
		if f.GetMessageType() != nil {
			fd.Kind = "message"
		} else if f.GetEnumType() != nil {
			fd.Kind = "enum"
		}
		fields = append(fields, fd)
	}
	return fields
}

// friendlyType turns a descriptor type enum into its .proto source name
// (e.g. TYPE_INT64 -> "int64").
func friendlyType(t descriptorpb.FieldDescriptorProto_Type) string {
	return strings.ToLower(strings.TrimPrefix(t.String(), "TYPE_"))
}

func fieldTypeString(f *desc.FieldDescriptor) string {
	switch {
	case f.IsMap():
		return "map<" + friendlyType(f.GetMapKeyType().GetType()) + ", " + friendlyType(f.GetMapValueType().GetType()) + ">"
	case f.IsRepeated():
		return "repeated " + singleTypeString(f)
	default:
		return singleTypeString(f)
	}
}

func singleTypeString(f *desc.FieldDescriptor) string {
	if mt := f.GetMessageType(); mt != nil {
		return mt.GetFullyQualifiedName()
	}
	if et := f.GetEnumType(); et != nil {
		return et.GetFullyQualifiedName()
	}
	return friendlyType(f.GetType())
}

func messageRows(dir string, fields []fieldDesc) [][]string {
	rows := [][]string{}
	for _, f := range fields {
		rows = append(rows, []string{dir, f.Name, f.Type, fmt.Sprintf("%d", f.Number)})
	}
	return rows
}
