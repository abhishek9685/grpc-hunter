# grpc-hunter

[![ci](https://github.com/abhishek9685/grpc-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishek9685/grpc-hunter/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A standalone, black-box **gRPC security testing suite** for authorized penetration tests and bug bounty programs.

`grpcurl` and `grpcui` let you *call* gRPC methods. `grpc-hunter` is built around the next step: **turning reflection into findings**. It runs an authorization matrix, probes status-code oracles for enumeration and information leaks, fuzzes every field with type-aware boundary values, and tests streaming endpoints for missing authentication and missing rate limiting — with no `.proto` compilation and no code generation.

Every command and every detection rule is demonstrated against a bundled deliberately vulnerable lab (`grpc-hacklab`) and covered by automated tests, including TLS, mTLS, reflection-disabled targets, and failure paths.

```
$ grpc-hunter authz -addr 127.0.0.1:50051 -insecure \
    -method bank.v1.BankService.GetAccount \
    -body '{"account_id":"acc-1001"}' \
    -token 'alice=Bearer user-1001' -token 'bob=Bearer user-1002'

[*] method: bank.v1.BankService.GetAccount
[*] request: {"accountId":"acc-1001"}

VARIANT  STATUS           LATENCY  RESPONSE
-------  ---------------  -------  ------------------------------------------------------------
none     Unauthenticated  0.0ms
alice    OK               0.5ms    {"accountId":"acc-1001","active":true,"email":"alice@exam...
bob      OK               0.0ms    {"accountId":"acc-1001","active":true,"email":"alice@exam...

[!] HIGH    IDOR_SUSPECT on bank.v1.BankService.GetAccount
    detail: principals "alice" and "bob" received identical data; object ownership is not enforced
      alice -> {"accountId":"acc-1001","active":true,"email":"alice@example.com","ownerName":"Alice Johnson","phone":"+1-555-0101"}
      bob -> {"accountId":"acc-1001","active":true,"email":"alice@example.com","ownerName":"Alice Johnson","phone":"+1-555-0101"}
```

---

## Features

| Command    | What it does                                                                                            | Findings                                                                      |
|------------|---------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------|
| `enum`     | Lists services, methods, RPC kinds and message types via server reflection (or local `.proto` files)    | —                                                                             |
| `describe` | Prints request/response fields with proto type names and field numbers                                  | —                                                                             |
| `call`     | Invokes any method (unary, server/client/bidi stream) with a JSON body and extra metadata               | —                                                                             |
| `authz`    | Calls a unary method unauthenticated plus once per principal and diffs status + canonical response      | `MISSING_AUTH` (HIGH), `IDOR_SUSPECT` (HIGH), `AUTH_RETURNS_EMPTY` (LOW)      |
| `oracle`   | Varies one request field across candidate values and diffs status codes and error messages              | `ENUMERATION` (MEDIUM), `INFO_LEAK` (MEDIUM), `SERVER_ERROR` (MEDIUM)         |
| `fuzz`     | Sends type-aware boundary payloads per field (one field mutated per request) and diffs against baseline | `STATUS_VARIANCE` (INFO), `SERVER_ERROR` (MEDIUM), `SLOW_PATH` (LOW)          |
| `stream`   | Tests streaming methods: unauthenticated access and a configurable client-stream flood                  | `MISSING_AUTH_STREAM` (HIGH), `NO_RATE_LIMIT` (MEDIUM)                        |
| `version`  | Prints the version                                                                                      | —                                                                             |

Highlights:

- **No protoc.** Messages are built dynamically from descriptors obtained via [gRPC server reflection](https://github.com/grpc/grpc/blob/master/doc/server-reflection.md); if reflection is disabled, point `-proto` at a directory of `.proto` files.
- **Findings, not raw RPCs.** Every command ends in a severity-tagged finding with evidence (or explicitly prints `[*] no findings`).
- **Machine-readable.** `-json` on every command emits a single JSON document on stdout; human progress goes to stderr, so `grpc-hunter ... -json | jq` works.
- **TLS, mTLS, SNI.** `-ca`, `-cert`, `-key`, `-servername`; plaintext with `-insecure`.
- **Single static binary.** Pure Go; no runtime dependencies.

## Install

```bash
# install the CLI and the vulnerable lab into $GOBIN / $GOPATH/bin
go install github.com/abhishek9685/grpc-hunter/cmd/grpc-hunter@latest
go install github.com/abhishek9685/grpc-hunter/cmd/grpc-hacklab@latest
```

Or build from a clone:

```bash
git clone https://github.com/abhishek9685/grpc-hunter.git
cd grpc-hunter
go build -o bin/grpc-hunter ./cmd/grpc-hunter
go build -o bin/grpc-hacklab ./cmd/grpc-hacklab
```

## Quick start

```bash
# terminal 1: start the vulnerable lab (from a clone: ./bin/grpc-hacklab)
grpc-hacklab -addr 127.0.0.1:50051

# terminal 2: enumerate it
grpc-hunter enum -addr 127.0.0.1:50051 -insecure
```

Or run the whole guided demo (builds, starts the lab, exercises all 7 commands, JSON mode and the reflection-disabled fallback, stops the lab):

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File demo\demo.ps1
```

```bash
# Linux / macOS
bash demo/demo.sh
```

## Usage

### Global flags (accepted by every command)

| Flag          | Default          | Description                                                        |
|---------------|------------------|--------------------------------------------------------------------|
| `-addr`       | `127.0.0.1:50051`| target `host:port`                                                 |
| `-insecure`   | `false`          | use plaintext (no TLS)                                             |
| `-ca`         |                  | CA certificate (PEM) used to verify the server                     |
| `-cert`       |                  | client certificate (PEM) for mTLS                                  |
| `-key`        |                  | client private key (PEM) for mTLS                                  |
| `-servername` |                  | override the TLS server name (SNI / verification)                  |
| `-proto`      |                  | directory of `.proto` files, fallback when reflection is disabled  |
| `-timeout`    | `10s`            | per-RPC timeout                                                    |
| `-verbose`    | `false`          | log outgoing metadata for unary calls to stderr                    |

`-body` accepts inline JSON or `@path/to/file.json`.

### `enum`

```
$ grpc-hunter enum -addr 127.0.0.1:50051 -insecure
SERVICE                 METHOD            TYPE           REQUEST                     RESPONSE
----------------------  ----------------  -------------  --------------------------  -------------------------
bank.v1.BankService     GetBalance        unary          bank.v1.AccountRequest      bank.v1.BalanceResponse
bank.v1.BankService     GetAccount        unary          bank.v1.AccountRequest      bank.v1.AccountResponse
bank.v1.BankService     GetAccountSecure  unary          bank.v1.AccountRequest      bank.v1.AccountResponse
bank.v1.BankService     TransferMoney     unary          bank.v1.TransferRequest     bank.v1.TransferResponse
events.v1.EventService  Subscribe         server-stream  events.v1.SubscribeRequest  events.v1.Event
events.v1.EventService  Publish           client-stream  events.v1.Event             events.v1.PublishResponse
users.v1.UserService    LookupUser        unary          users.v1.UserRequest        users.v1.UserResponse
users.v1.UserService    CreateUser        unary          users.v1.CreateUserRequest  users.v1.UserResponse

[*] discovered 3 services, 8 methods (6 unary, 2 streaming)
```

If the server has reflection disabled:

```
$ grpc-hunter enum -addr 127.0.0.1:50052 -insecure -timeout 2s
[-] server reflection is not enabled on target; provide .proto files with -proto <dir>

$ grpc-hunter enum -addr 127.0.0.1:50052 -insecure -proto internal/lab/protos -timeout 2s
... 3 services, 8 methods discovered from local .proto files ...
```

### `describe`

```
$ grpc-hunter describe -addr 127.0.0.1:50051 -insecure -service bank.v1.BankService -method TransferMoney

bank.v1.BankService.TransferMoney (unary)
DIR  FIELD         TYPE    #
---  ------------  ------  -
in   from_account  string  1
in   to_account    string  2
in   amount_cents  int64   3
DIR  FIELD           TYPE    #
---  --------------  ------  -
out  transaction_id  string  1
out  status          string  2
```

### `call`

```
$ grpc-hunter call -addr 127.0.0.1:50051 -insecure \
    -method bank.v1.BankService.GetBalance -body '{"account_id":"acc-1001"}'
{
  "accountId": "acc-1001",
  "balanceCents": "4200000",
  "currency": "EUR"
}
```

### `authz`

Calls the method once with **no credentials** and once per `-token label=headerValue` (the header is `authorization`), then applies three rules:

1. unauthenticated call returns `OK` with non-empty data → **`MISSING_AUTH` (HIGH)**
2. unauthenticated call returns `OK` with an empty response while an authenticated principal gets data → **`AUTH_RETURNS_EMPTY` (LOW)** (fails open)
3. two different principals both get `OK` and **byte-identical, non-empty** responses (canonical JSON comparison) → **`IDOR_SUSPECT` (HIGH)**

```
$ grpc-hunter authz -addr 127.0.0.1:50051 -insecure -method bank.v1.BankService.GetBalance \
    -body '{"account_id":"acc-1001"}' -token 'alice=Bearer user-1001'

VARIANT  STATUS  LATENCY  RESPONSE
-------  ------  -------  ------------------------------------------------------------
none     OK      0.5ms    {"accountId":"acc-1001","balanceCents":"4200000","currenc...
alice    OK      0.0ms    {"accountId":"acc-1001","balanceCents":"4200000","currenc...

[!] HIGH    MISSING_AUTH on bank.v1.BankService.GetBalance
    detail: endpoint returns sensitive data without any authentication
      none -> {"accountId":"acc-1001","balanceCents":"4200000","currency":"EUR"}
```

```
$ grpc-hunter authz -addr 127.0.0.1:50051 -insecure -method bank.v1.BankService.GetAccountSecure \
    -body '{"account_id":"acc-1001"}' -token 'alice=Bearer user-1001' -token 'bob=Bearer user-1002'

VARIANT  STATUS            LATENCY  RESPONSE
-------  ----------------  -------  ------------------------------------------------------------
none     Unauthenticated   0.5ms
alice    OK                0.0ms    {"accountId":"acc-1001","active":true,"email":"alice@exam...
bob      PermissionDenied  0.0ms
[*] no findings
```

### `oracle`

Sends the base body once per value in `-values` (comma-separated), each time with `-field` set (values are converted to the field's proto type):

- two or more distinct status codes among the responses → **`ENUMERATION` (MEDIUM)**
- any error message contains internal implementation markers (`host=`, `.internal`, `redis`, `mysql`, stack traces, file paths, ...) → **`INFO_LEAK` (MEDIUM)**
- any response is `INTERNAL` / `UNKNOWN` → **`SERVER_ERROR` (MEDIUM)**

```
$ grpc-hunter oracle -addr 127.0.0.1:50051 -insecure -method users.v1.UserService.LookupUser \
    -field user_id -values u-1001,u-1002,u-9999 -token 'Bearer user-1001'

VALUE   STATUS    MESSAGE
------  --------  --------------------------------------------------------------------------------
u-1001  OK        {"email":"alice@example.com","name":"Alice Johnson","role":"customer","userId...
u-1002  OK        {"email":"bob@example.com","name":"Bob Smith","role":"customer","userId":"u-1...
u-9999  NotFound  lookup failed for u-9999: cache miss (backend=user-store-prod, host=redis-mas...

[!] MEDIUM  ENUMERATION on users.v1.UserService.LookupUser
    detail: field "user_id" produces 2 distinct status codes; resource existence can be inferred
      value "u-1001" -> OK
      value "u-9999" -> NotFound

[!] MEDIUM  INFO_LEAK on users.v1.UserService.LookupUser
    detail: error messages for field "user_id" leak internal implementation details
      value "u-9999" -> NotFound: "lookup failed for u-9999: cache miss (backend=user-store-prod, host=redis-master-01.internal, region=us-east-1)"
```

### `fuzz`

For each singular field in the request message, sends type-aware edge-case payloads (empty string, huge string, NUL byte, multi-byte UTF-8, traversal, format strings, script tags, integer min/max, negative/zero values, enums outside range, ...) with one field mutated per request, then diffs each result against the baseline call:

- status differs from baseline → **`STATUS_VARIANCE` (INFO)** (25 inputs in the lab)
- status is `INTERNAL` / `UNKNOWN` → **`SERVER_ERROR` (MEDIUM)**
- latency > 2× baseline and > 100 ms → **`SLOW_PATH` (LOW)**

```
$ grpc-hunter fuzz -addr 127.0.0.1:50051 -insecure -method bank.v1.BankService.TransferMoney \
    -body '{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}'

FIELD         INPUT                        STATUS           DELTA                LATENCY
------------  ---------------------------  ---------------  -------------------  -------
from_account  ""                           InvalidArgument  OK->InvalidArgument  0.0ms
from_account  "A"                          NotFound         OK->NotFound         0.0ms
amount_cents  0                            InvalidArgument  OK->InvalidArgument  0.5ms
amount_cents  1                            OK                                    0.0ms
amount_cents  -1                           InvalidArgument  OK->InvalidArgument  0.0ms
amount_cents  9223372036854775807          OK                                    0.0ms
amount_cents  -9223372036854775808         InvalidArgument  OK->InvalidArgument  0.0ms
...

[!] INFO    STATUS_VARIANCE on bank.v1.BankService.TransferMoney
    detail: 25 input(s) changed the status code relative to baseline
      from_account="": OK->InvalidArgument
      ...
      ... and 13 more
```

### `stream`

With no `-method`, tests every streaming method on the server. With no `-token`, tests unauthenticated access:

- server-streaming delivers messages, or client-streaming/bidi accepts a stream, without credentials → **`MISSING_AUTH_STREAM` (HIGH)**
- a client-stream/bidi flood of `-messages N` (default 1000) is fully accepted with no `RESOURCE_EXHAUSTED` → **`NO_RATE_LIMIT` (MEDIUM)**

```
$ grpc-hunter stream -addr 127.0.0.1:50051 -insecure -messages 500

METHOD                            TYPE           STATUS  COUNTS           NOTE
--------------------------------  -------------  ------  ---------------  -------------------------------------
events.v1.EventService.Subscribe  server-stream  OK      sent=0 recv=3    unauthenticated stream delivered data
events.v1.EventService.Publish    client-stream  OK      sent=500 recv=0  no rate limiting

[!] HIGH    MISSING_AUTH_STREAM on events.v1.EventService.Subscribe
    detail: server-streaming endpoint delivered 3 message(s) without authentication
      no metadata sent; stream delivered data

[!] HIGH    MISSING_AUTH_STREAM on events.v1.EventService.Publish
    detail: client-streaming endpoint accepted 500 message(s) without authentication
      no metadata sent; server accepted the stream

[!] MEDIUM  NO_RATE_LIMIT on events.v1.EventService.Publish
    detail: server accepted 500 messages in one stream without throttling
      sent 500, accepted 500, no RESOURCE_EXHAUSTED
```

### JSON output

Add `-json` to any command. Stdout is then a single JSON document; informational lines and tables go to stderr.

```
$ grpc-hunter authz ... -json 2>/dev/null
[
  {
    "severity": "HIGH",
    "type": "MISSING_AUTH",
    "method": "bank.v1.BankService.GetBalance",
    "detail": "endpoint returns sensitive data without any authentication",
    "evidence": [
      "none -> {\"accountId\":\"acc-1001\",\"balanceCents\":\"4200000\",\"currency\":\"EUR\"}"
    ]
  }
]
```

## The vulnerable lab (`grpc-hacklab`)

A single dynamic gRPC server containing three services and eight methods. Everything is in-memory; no external database.

| Endpoint                             | Deliberate bug                                                    | Expected result                                                   |
|--------------------------------------|-------------------------------------------------------------------|-------------------------------------------------------------------|
| `bank.v1.BankService/GetBalance`     | no authentication at all                                          | `authz` → `MISSING_AUTH` (HIGH)                                   |
| `bank.v1.BankService/GetAccount`     | auth required, but any valid token can read any account (IDOR)   | `authz` → `IDOR_SUSPECT` (HIGH)                                   |
| `bank.v1.BankService/GetAccountSecure` | secure baseline: valid token + owner match                      | `authz` → no findings                                             |
| `bank.v1.BankService/TransferMoney`  | money movement without authentication                             | `authz` → `MISSING_AUTH` (HIGH)                                   |
| `users.v1.UserService/LookupUser`    | user enumeration via status codes + internal error detail leak    | `oracle` → `ENUMERATION`, `INFO_LEAK` (MEDIUM)                    |
| `users.v1.UserService/CreateUser`    | secure baseline: admin-only                                      | `authz` → no findings                                             |
| `events.v1.EventService/Subscribe`   | server-streaming without authentication                           | `stream` → `MISSING_AUTH_STREAM` (HIGH)                           |
| `events.v1.EventService/Publish`     | client-streaming without authentication and without rate limiting | `stream` → `MISSING_AUTH_STREAM` (HIGH), `NO_RATE_LIMIT` (MEDIUM) |

Lab credentials (sent as the `authorization` metadata header):

| Header value          | Principal                        |
|-----------------------|----------------------------------|
| `Bearer admin-token`  | admin                            |
| `Bearer user-1001`    | Alice (accounts `acc-1001`)      |
| `Bearer user-1002`    | Bob (accounts `acc-1002`)        |

Lab flags: `-addr`, `-tls-cert` / `-tls-key` (serve TLS), `-no-reflection` (simulate hardened servers to test the `-proto` fallback).

## Tests

```bash
go test ./...            # 39 top-level tests (+13 subtests)
go vet ./...
CGO_ENABLED=1 go test -race ./...   # requires a C compiler
```

- **16 unit tests** cover the building blocks: JSON body decoding and canonicalization (large `int64` precision preserved), token/key-value parsing, type-aware field value parsing (all scalar kinds, bytes, enums), boundary value generation, field type naming, evidence capping, and every detection analyzer.
- **23 integration tests** start a real `grpc-hacklab` on an ephemeral port (`127.0.0.1:0`) and drive the actual client end to end:
  - reflection enumeration (3 services, 8 methods), unknown service/method errors
  - dynamic call, malformed JSON body, unknown field
  - `authz` on all lab endpoints: `MISSING_AUTH`, `IDOR_SUSPECT`, secure baselines produce no findings, admin-only endpoint produces no HIGH finding, streaming method rejected
  - `oracle`: `ENUMERATION` + `INFO_LEAK` on `LookupUser`, unknown field error
  - `fuzz`: `STATUS_VARIANCE` with `amount_cents=0 → InvalidArgument`, no unexpected server errors
  - `stream`: server-stream and client-stream detection, no-rate-limit, both streaming methods found by default, unary method rejected
  - **TLS**: self-signed CA + server certificate generated in-test, verified via `-ca`; untrusted server rejected
  - **mTLS**: server requires and verifies client certificates; succeeds with `-cert`/`-key`, fails without
  - **reflection disabled**: actionable error without `-proto`; full enumeration and detection with `-proto`
  - unreachable server, dial errors (empty address, missing CA file, cert without key)

The suite passes on Windows and Linux, and `go test -race` reports no data races.

## Project layout

```
grpc-hunter/
├── cmd/
│   ├── grpc-hunter/          CLI entry point (flag wiring, usage)
│   └── grpc-hacklab/         vulnerable lab server binary
├── internal/
│   ├── app/                  commands: enum, describe, call, authz, oracle, fuzz, stream
│   │   ├── app_test.go          unit tests (parsers, analyzers, field typing)
│   │   └── integration_test.go  live-lab tests incl. TLS, mTLS, fallback, failures
│   ├── dial/                 gRPC dialing (TLS / mTLS / insecure)
│   ├── lab/                  vulnerable lab: dynamic server, handlers, embedded .proto files
│   ├── out/                  tables, findings, JSON output helpers
│   └── reflectx/             descriptor resolution: server reflection + .proto fallback
├── demo/
│   ├── demo.ps1              guided end-to-end demo (Windows PowerShell)
│   └── demo.sh               guided end-to-end demo (Linux / macOS bash)
├── Makefile
└── LICENSE
```

## Scope, limitations and responsible use

- **Authorized targets only.** `authz`, `oracle`, `fuzz` and `stream` send real requests, and some of them change server state (the lab's `TransferMoney` actually moves money). Only run them against systems you own or have explicit written permission to test.
- **Do not expose `grpc-hacklab` publicly.** It is intentionally vulnerable and has no hardening whatsoever.
- The `INFO_LEAK` rule is heuristic: it flags error messages containing common internal-detail markers, so treat it as a lead to verify manually, not proof of a breach.
- `IDOR_SUSPECT` compares response bodies of two principals on the *same* request. It does not prove which principal owns the object; verify manually.
- `NO_RATE_LIMIT` is measured on a single stream with a bounded flood; a server could still throttle across streams.
- Targets without server reflection need `-proto <dir>` containing the relevant `.proto` files (and their imports).
- Not covered (yet): HTTP/2-level attacks (request smuggling, rapid reset), gRPC-Web, descriptor-set files (`.pb`), and automatic protoc invocation.

## License

[MIT](LICENSE)

## Author

Abhishek — [github.com/abhishek9685](https://github.com/abhishek9685)
