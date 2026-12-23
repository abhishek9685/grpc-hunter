#!/usr/bin/env bash
# grpc-hunter end-to-end demo against the bundled vulnerable lab.
#
# Usage (from the repo root):
#   bash demo/demo.sh            # builds binaries, starts the lab, runs all commands
#   PORT=50051 bash demo/demo.sh
#
# The script builds both binaries, starts grpc-hacklab on a local port, runs
# every grpc-hunter command against it, and stops the lab on exit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PORT="${PORT:-50051}"
ADDR="127.0.0.1:${PORT}"
ADDR_NOREFL="127.0.0.1:$((PORT + 1))"
HUNTER="$ROOT/bin/grpc-hunter"
LAB="$ROOT/bin/grpc-hacklab"

echo "==> building grpc-hunter and grpc-hacklab"
go build -o "$HUNTER" ./cmd/grpc-hunter
go build -o "$LAB" ./cmd/grpc-hacklab

TMP="$(mktemp -d)"
LAB_PID=""
LAB2_PID=""

cleanup() {
    [ -n "$LAB_PID" ] && kill "$LAB_PID" 2>/dev/null || true
    [ -n "$LAB2_PID" ] && kill "$LAB2_PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

printf '%s' '{"account_id":"acc-1001"}' > "$TMP/acc1.json"
printf '%s' '{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}' > "$TMP/transfer.json"
printf '%s' '{"name":"Eve","email":"eve@example.com"}' > "$TMP/create_user.json"
ACC1="@$TMP/acc1.json"
TRANSFER="@$TMP/transfer.json"
CREATE_USER="@$TMP/create_user.json"

wait_port() {
    local host="${1%:*}" port="${1#*:}"
    for _ in $(seq 1 100); do
        if (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null; then
            exec 3>&- 3<&-
            return 0
        fi
        sleep 0.1
    done
    return 1
}

step() {
    echo
    echo "=============================================================================="
    echo "  $1"
    echo "=============================================================================="
}

hunter() {
    "$HUNTER" "$@"
}

echo "==> starting grpc-hacklab on $ADDR"
"$LAB" -addr "$ADDR" >"$TMP/lab.out.log" 2>"$TMP/lab.err.log" &
LAB_PID=$!
wait_port "$ADDR" || { echo "grpc-hacklab did not become reachable on $ADDR" >&2; exit 1; }

step "1. enum - discover services and methods through server reflection"
hunter enum -addr "$ADDR" -insecure

step "2. describe - request and response schema of TransferMoney"
hunter describe -addr "$ADDR" -insecure -service bank.v1.BankService -method TransferMoney

step "3. call - unauthenticated call to GetBalance (returns real data)"
hunter call -addr "$ADDR" -insecure -method bank.v1.BankService.GetBalance -body "$ACC1"

step "4. authz - GetBalance: HIGH MISSING_AUTH (no authentication at all)"
hunter authz -addr "$ADDR" -insecure -method bank.v1.BankService.GetBalance -body "$ACC1" \
    -token "alice=Bearer user-1001"

step "5. authz - GetAccount: HIGH IDOR_SUSPECT (alice and bob both receive alice's account)"
hunter authz -addr "$ADDR" -insecure -method bank.v1.BankService.GetAccount -body "$ACC1" \
    -token "alice=Bearer user-1001" -token "bob=Bearer user-1002"

step "6. authz - GetAccountSecure: secure baseline, no findings"
hunter authz -addr "$ADDR" -insecure -method bank.v1.BankService.GetAccountSecure -body "$ACC1" \
    -token "alice=Bearer user-1001" -token "bob=Bearer user-1002"

step "7. authz - TransferMoney: HIGH MISSING_AUTH (money movement with no credentials)"
hunter authz -addr "$ADDR" -insecure -method bank.v1.BankService.TransferMoney -body "$TRANSFER" \
    -token "alice=Bearer user-1001"

step "8. authz - CreateUser: admin-only baseline, no findings"
hunter authz -addr "$ADDR" -insecure -method users.v1.UserService.CreateUser -body "$CREATE_USER" \
    -token "alice=Bearer user-1001" -token "admin=Bearer admin-token"

step "9. oracle - LookupUser: ENUMERATION + INFO_LEAK from status codes and error text"
hunter oracle -addr "$ADDR" -insecure -method users.v1.UserService.LookupUser -field user_id \
    -values "u-1001,u-1002,u-9999" -token "Bearer user-1001"

step "10. fuzz - TransferMoney: type-aware boundary payloads, STATUS_VARIANCE vs baseline"
hunter fuzz -addr "$ADDR" -insecure -method bank.v1.BankService.TransferMoney -body "$TRANSFER"

step "11. stream - Subscribe and Publish: MISSING_AUTH_STREAM + NO_RATE_LIMIT"
hunter stream -addr "$ADDR" -insecure -messages 500

step "12. -json mode: stdout is machine-readable JSON only (progress goes to stderr)"
JSON_OUT="$(hunter authz -addr "$ADDR" -insecure -method bank.v1.BankService.GetAccount -body "$ACC1" \
    -token "alice=Bearer user-1001" -token "bob=Bearer user-1002" -json 2>/dev/null)"
echo "==> stdout of -json run:"
echo "$JSON_OUT"

echo
echo "==> starting grpc-hacklab with reflection disabled on $ADDR_NOREFL"
"$LAB" -addr "$ADDR_NOREFL" -no-reflection >"$TMP/lab2.out.log" 2>"$TMP/lab2.err.log" &
LAB2_PID=$!
wait_port "$ADDR_NOREFL" || { echo "grpc-hacklab (no reflection) did not become reachable on $ADDR_NOREFL" >&2; exit 1; }

step "13. reflection disabled: enum fails with an actionable error (expected, exit != 0)"
hunter enum -addr "$ADDR_NOREFL" -insecure -timeout 2s && echo "UNEXPECTED SUCCESS" || echo "exit code: $? (expected non-zero)"

step "14. -proto fallback: enum works against the same server with local .proto files"
hunter enum -addr "$ADDR_NOREFL" -insecure -proto internal/lab/protos -timeout 2s

step "15. -proto fallback: authz still detects the IDOR without reflection"
hunter authz -addr "$ADDR_NOREFL" -insecure -proto internal/lab/protos -method bank.v1.BankService.GetAccount \
    -body "$ACC1" -token "alice=Bearer user-1001" -token "bob=Bearer user-1002"

echo
echo "==> demo complete"
