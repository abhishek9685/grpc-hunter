# grpc-hunter end-to-end demo against the bundled vulnerable lab.
#
# Usage (from the repo root):
#   powershell -ExecutionPolicy Bypass -File demo\demo.ps1 [-Port 50051] [-NoBuild]
#
# The script builds both binaries, starts grpc-hacklab on a local port, runs
# every grpc-hunter command against it, and stops the lab on exit.
param(
    [int]$Port = 50051,
    [switch]$NoBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$hunter = Join-Path $root "bin\grpc-hunter.exe"
$lab = Join-Path $root "bin\grpc-hacklab.exe"

if (-not $NoBuild) {
    Write-Host "==> building grpc-hunter and grpc-hacklab" -ForegroundColor Cyan
    go build -o $hunter ./cmd/grpc-hunter
    if ($LASTEXITCODE -ne 0) { throw "go build grpc-hunter failed" }
    go build -o $lab ./cmd/grpc-hacklab
    if ($LASTEXITCODE -ne 0) { throw "go build grpc-hacklab failed" }
}

$addr = "127.0.0.1:$Port"
$addrNoRefl = "127.0.0.1:$($Port + 1)"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("grpc-hunter-demo-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

# Request bodies are written to files and passed as "@file" because Windows
# PowerShell 5.1 corrupts inline JSON containing double quotes when invoking
# native executables.
$acc1Body = Join-Path $tmp "acc1.json"
$transferBody = Join-Path $tmp "transfer.json"
$createUserBody = Join-Path $tmp "create_user.json"
Set-Content -Path $acc1Body -Value '{"account_id":"acc-1001"}' -Encoding ASCII
Set-Content -Path $transferBody -Value '{"from_account":"acc-1001","to_account":"acc-1002","amount_cents":100}' -Encoding ASCII
Set-Content -Path $createUserBody -Value '{"name":"Eve","email":"eve@example.com"}' -Encoding ASCII

function Wait-Port {
    param([string]$Target, [int]$Seconds = 10)
    $parts = $Target.Split(":")
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $client.Connect($parts[0], [int]$parts[1])
            $client.Close()
            return $true
        } catch {
            Start-Sleep -Milliseconds 150
        }
    }
    return $false
}

function Invoke-Step {
    param([string]$Title, [string[]]$HunterArgs)
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    Write-Host "  $Title" -ForegroundColor Yellow
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    & $hunter @HunterArgs
    if ($LASTEXITCODE -ne 0) {
        throw "grpc-hunter $($HunterArgs -join ' ') exited with code $LASTEXITCODE"
    }
}

$labProc = $null
$labProc2 = $null
try {
    Write-Host "==> starting grpc-hacklab on $addr" -ForegroundColor Cyan
    $labProc = Start-Process -FilePath $lab -ArgumentList "-addr", $addr -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $tmp "lab.out.log") -RedirectStandardError (Join-Path $tmp "lab.err.log")
    if (-not (Wait-Port $addr)) { throw "grpc-hacklab did not become reachable on $addr" }

    Invoke-Step "1. enum - discover services and methods through server reflection" `
        @("enum", "-addr", $addr, "-insecure")

    Invoke-Step "2. describe - request and response schema of TransferMoney" `
        @("describe", "-addr", $addr, "-insecure", "-service", "bank.v1.BankService", "-method", "TransferMoney")

    Invoke-Step "3. call - unauthenticated call to GetBalance (returns real data)" `
        @("call", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.GetBalance", "-body", "@$acc1Body")

    Invoke-Step "4. authz - GetBalance: HIGH MISSING_AUTH (no authentication at all)" `
        @("authz", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.GetBalance", "-body", "@$acc1Body",
          "-token", "alice=Bearer user-1001")

    Invoke-Step "5. authz - GetAccount: HIGH IDOR_SUSPECT (alice and bob both receive alice's account)" `
        @("authz", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.GetAccount", "-body", "@$acc1Body",
          "-token", "alice=Bearer user-1001", "-token", "bob=Bearer user-1002")

    Invoke-Step "6. authz - GetAccountSecure: secure baseline, no findings" `
        @("authz", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.GetAccountSecure", "-body", "@$acc1Body",
          "-token", "alice=Bearer user-1001", "-token", "bob=Bearer user-1002")

    Invoke-Step "7. authz - TransferMoney: HIGH MISSING_AUTH (money movement with no credentials)" `
        @("authz", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.TransferMoney", "-body", "@$transferBody",
          "-token", "alice=Bearer user-1001")

    Invoke-Step "8. authz - CreateUser: admin-only baseline, no findings" `
        @("authz", "-addr", $addr, "-insecure", "-method", "users.v1.UserService.CreateUser", "-body", "@$createUserBody",
          "-token", "alice=Bearer user-1001", "-token", "admin=Bearer admin-token")

    Invoke-Step "9. oracle - LookupUser: ENUMERATION + INFO_LEAK from status codes and error text" `
        @("oracle", "-addr", $addr, "-insecure", "-method", "users.v1.UserService.LookupUser", "-field", "user_id",
          "-values", "u-1001,u-1002,u-9999", "-token", "Bearer user-1001")

    Invoke-Step "10. fuzz - TransferMoney: type-aware boundary payloads, STATUS_VARIANCE vs baseline" `
        @("fuzz", "-addr", $addr, "-insecure", "-method", "bank.v1.BankService.TransferMoney", "-body", "@$transferBody")

    Invoke-Step "11. stream - Subscribe and Publish: MISSING_AUTH_STREAM + NO_RATE_LIMIT" `
        @("stream", "-addr", $addr, "-insecure", "-messages", "500")

    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    Write-Host "  12. -json mode: stdout is machine-readable JSON only (progress goes to stderr)" -ForegroundColor Yellow
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    # Native stderr must not abort the script: with ErrorActionPreference=Stop,
    # PowerShell 5.1 wraps redirected native stderr in a terminating error.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $json = (& $hunter authz -addr $addr -insecure -method bank.v1.BankService.GetAccount -body "@$acc1Body" `
            -token "alice=Bearer user-1001" -token "bob=Bearer user-1002" -json 2>$null) -join "`n"
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($code -ne 0) { throw "grpc-hunter authz -json exited with code $code" }
    $parsed = $json | ConvertFrom-Json
    $summary = ($parsed | ForEach-Object { "$($_.severity) $($_.type)" }) -join ", "
    Write-Host "==> stdout parsed as JSON: $($parsed.Count) finding(s): $summary"

    Write-Host ""
    Write-Host "==> starting grpc-hacklab with reflection disabled on $addrNoRefl" -ForegroundColor Cyan
    $labProc2 = Start-Process -FilePath $lab -ArgumentList "-addr", $addrNoRefl, "-no-reflection" -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $tmp "lab2.out.log") -RedirectStandardError (Join-Path $tmp "lab2.err.log")
    if (-not (Wait-Port $addrNoRefl)) { throw "grpc-hacklab (no reflection) did not become reachable on $addrNoRefl" }

    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    Write-Host "  13. reflection disabled: enum fails with an actionable error (expected, exit != 0)" -ForegroundColor Yellow
    Write-Host ("=" * 78) -ForegroundColor DarkGray
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $noreflOut = & $hunter enum -addr $addrNoRefl -insecure -timeout 2s 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    $noreflOut | ForEach-Object { Write-Host "$_" }
    Write-Host "exit code: $code (expected non-zero)"

    Invoke-Step "14. -proto fallback: enum works against the same server with local .proto files" `
        @("enum", "-addr", $addrNoRefl, "-insecure", "-proto", "internal/lab/protos", "-timeout", "2s")

    Invoke-Step "15. -proto fallback: authz still detects the IDOR without reflection" `
        @("authz", "-addr", $addrNoRefl, "-insecure", "-proto", "internal/lab/protos", "-method", "bank.v1.BankService.GetAccount",
          "-body", "@$acc1Body", "-token", "alice=Bearer user-1001", "-token", "bob=Bearer user-1002")

    Write-Host ""
    Write-Host "==> demo complete" -ForegroundColor Green
} finally {
    foreach ($proc in @($labProc, $labProc2)) {
        if ($proc -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
