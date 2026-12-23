package lab

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/jhump/protoreflect/desc"
	"github.com/jhump/protoreflect/dynamic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ---------------------------------------------------------------------------
// Sample data
// ---------------------------------------------------------------------------

type account struct {
	id           string
	owner        string
	ownerToken   string
	email        string
	phone        string
	balanceCents int64
	currency     string
	active       bool
}

type user struct {
	id    string
	name  string
	email string
	role  string
}

var accounts = map[string]account{
	"acc-1001": {"acc-1001", "Alice Johnson", "user-1001", "alice@example.com", "+1-555-0101", 4200000, "EUR", true},
	"acc-1002": {"acc-1002", "Bob Smith", "user-1002", "bob@example.com", "+1-555-0102", 133700, "USD", true},
}

var users = map[string]user{
	"u-1001": {"u-1001", "Alice Johnson", "alice@example.com", "customer"},
	"u-1002": {"u-1002", "Bob Smith", "bob@example.com", "customer"},
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

// authPrincipal extracts the caller identity from gRPC metadata.
// Valid principals: "admin-token", "user-1001", "user-1002".
func authPrincipal(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 || vals[0] == "" {
		return "", status.Error(codes.Unauthenticated, "missing authorization metadata")
	}
	tok := strings.TrimSpace(strings.TrimPrefix(vals[0], "Bearer "))
	if tok == "" {
		return "", status.Error(codes.Unauthenticated, "empty bearer token")
	}
	switch tok {
	case "admin-token":
		return "admin", nil
	case "user-1001":
		return "user-1001", nil
	case "user-1002":
		return "user-1002", nil
	default:
		return "", status.Error(codes.Unauthenticated, "invalid bearer token")
	}
}

// ---------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------

func getStr(msg *dynamic.Message, field string) string {
	v, err := msg.TryGetFieldByName(field)
	if err != nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func getInt64(msg *dynamic.Message, field string) int64 {
	v, err := msg.TryGetFieldByName(field)
	if err != nil {
		return 0
	}
	n, _ := v.(int64)
	return n
}

func newTxnID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "txn-0000000000000000"
	}
	return "txn-" + hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// bank.v1.BankService
// ---------------------------------------------------------------------------

// hGetBalance â€” VULNERABILITY: no authentication check whatsoever.
func hGetBalance(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	id := getStr(in, "account_id")
	acc, ok := accounts[id]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "no account with id %q", id)
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("bank.v1.BalanceResponse"))
	out.SetFieldByName("account_id", acc.id)
	out.SetFieldByName("balance_cents", acc.balanceCents)
	out.SetFieldByName("currency", acc.currency)
	return out, nil
}

// hGetAccount â€” VULNERABILITY: authentication enforced but ownership NOT
// checked (IDOR): any authenticated user can read any account.
func hGetAccount(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	if _, err := authPrincipal(ctx); err != nil {
		return nil, err
	}
	id := getStr(in, "account_id")
	acc, ok := accounts[id]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "no account with id %q", id)
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("bank.v1.AccountResponse"))
	out.SetFieldByName("account_id", acc.id)
	out.SetFieldByName("owner_name", acc.owner)
	out.SetFieldByName("email", acc.email)
	out.SetFieldByName("phone", acc.phone)
	out.SetFieldByName("active", acc.active)
	return out, nil
}

// hGetAccountSecure â€” secure baseline: auth + ownership both enforced.
func hGetAccountSecure(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	p, err := authPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	id := getStr(in, "account_id")
	acc, ok := accounts[id]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "no account with id %q", id)
	}
	if p != "admin" && p != acc.ownerToken {
		return nil, status.Error(codes.PermissionDenied, "you do not have permission to view this account")
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("bank.v1.AccountResponse"))
	out.SetFieldByName("account_id", acc.id)
	out.SetFieldByName("owner_name", acc.owner)
	out.SetFieldByName("email", acc.email)
	out.SetFieldByName("phone", acc.phone)
	out.SetFieldByName("active", acc.active)
	return out, nil
}

// hTransferMoney â€” VULNERABILITY: sensitive money-movement operation with no
// authentication check.
func hTransferMoney(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	from := getStr(in, "from_account")
	to := getStr(in, "to_account")
	amount := getInt64(in, "amount_cents")
	if from == "" || to == "" {
		return nil, status.Error(codes.InvalidArgument, "from_account and to_account are required")
	}
	if amount <= 0 {
		return nil, status.Error(codes.InvalidArgument, "amount_cents must be a positive integer")
	}
	if _, ok := accounts[from]; !ok {
		return nil, status.Errorf(codes.NotFound, "source account %q does not exist", from)
	}
	if _, ok := accounts[to]; !ok {
		return nil, status.Errorf(codes.InvalidArgument, "destination account %q does not exist", to)
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("bank.v1.TransferResponse"))
	out.SetFieldByName("transaction_id", newTxnID())
	out.SetFieldByName("status", "COMPLETED")
	return out, nil
}

// ---------------------------------------------------------------------------
// users.v1.UserService
// ---------------------------------------------------------------------------

// hLookupUser â€” VULNERABILITIES:
//  1. distinct status codes for existing vs missing ids (enumeration)
//  2. error message leaks internal infrastructure details
func hLookupUser(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	if _, err := authPrincipal(ctx); err != nil {
		return nil, err
	}
	uid := getStr(in, "user_id")
	u, ok := users[uid]
	if !ok {
		// Deliberate leak: internal hostname + region + cache topology.
		return nil, status.Errorf(codes.NotFound,
			"lookup failed for %s: cache miss (backend=user-store-prod, host=redis-master-01.internal, region=us-east-1)",
			uid)
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("users.v1.UserResponse"))
	out.SetFieldByName("user_id", u.id)
	out.SetFieldByName("name", u.name)
	out.SetFieldByName("email", u.email)
	out.SetFieldByName("role", u.role)
	return out, nil
}

// hCreateUser â€” secure baseline: admin-only, least privilege enforced.
func hCreateUser(ctx context.Context, in *dynamic.Message) (*dynamic.Message, error) {
	p, err := authPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if p != "admin" {
		return nil, status.Error(codes.PermissionDenied, "only administrators can create users")
	}
	name := getStr(in, "name")
	email := getStr(in, "email")
	if name == "" || email == "" {
		return nil, status.Error(codes.InvalidArgument, "name and email are required")
	}
	out := dynamic.NewMessage(in.GetMessageDescriptor().GetFile().FindMessage("users.v1.UserResponse"))
	out.SetFieldByName("user_id", "u-"+newTxnID())
	out.SetFieldByName("name", name)
	out.SetFieldByName("email", email)
	out.SetFieldByName("role", "customer")
	return out, nil
}

// ---------------------------------------------------------------------------
// events.v1.EventService
// ---------------------------------------------------------------------------

// hSubscribe â€” VULNERABILITY: server-streaming endpoint with no auth check.
func (r *registry) hSubscribe(ctx context.Context, m *desc.MethodDescriptor, stream grpc.ServerStream) error {
	req := r.msgF.NewMessage(m.GetInputType()).(*dynamic.Message)
	if err := stream.RecvMsg(req); err != nil {
		return err
	}
	topic := getStr(req, "topic")
	for i := 1; i <= 3; i++ {
		ev := r.msgF.NewMessage(m.GetOutputType()).(*dynamic.Message)
		ev.SetFieldByName("topic", topic)
		ev.SetFieldByName("payload", fmt.Sprintf("event-%d: new order placed", i))
		ev.SetFieldByName("timestamp", int64(1700000000+i))
		if err := stream.SendMsg(ev); err != nil {
			return err
		}
	}
	return nil
}

// hPublish â€” VULNERABILITIES:
//  1. client-streaming endpoint with no auth check
//  2. no rate limiting (accepts an unbounded number of messages)
func (r *registry) hPublish(ctx context.Context, m *desc.MethodDescriptor, stream grpc.ServerStream) error {
	const maxAccepted = 100000
	count := 0
	for {
		msg := r.msgF.NewMessage(m.GetInputType()).(*dynamic.Message)
		if err := stream.RecvMsg(msg); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		count++
		if count > maxAccepted {
			return status.Error(codes.ResourceExhausted, "message rate limit exceeded")
		}
	}
	out := r.msgF.NewMessage(m.GetOutputType()).(*dynamic.Message)
	out.SetFieldByName("accepted", int32(count))
	return stream.SendMsg(out)
}
