# Runs every tigr-dns test from a clean checkout.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1 [-Daomai PATH] [-Native]
#
# The pure tests run with `daomai run` (and again as native builds with -Native). The adapter test
# builds a loopback DNS server and a client natively, needs tigr-net (installed into a temp
# folder with `daomai install tigr-net`), and talks only to 127.0.0.1.
# Online tests are never run here; see tests/online_test.tg.
param(
    [string]$Daomai = "daomai",
    [switch]$Native,
    [switch]$SkipAdapter
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$failed = 0

$pure = "test_ip", "test_names_config", "test_codec_golden", "test_resolver", "test_go_replay", "test_capture_replay"
foreach ($t in $pure) {
    $mode = @()
    if ($Native) { $mode = @("--native") }
    $out = & $Daomai run @mode --path . "tests\$t.tg" 2>&1 | Out-String
    $line = ($out.Trim() -split "`n")[-1].Trim()
    Write-Host ("{0,-22} {1}" -f $t, $line)
    if ($LASTEXITCODE -ne 0) { $failed++; Write-Host $out }
}

if (-not $SkipAdapter) {
    $work = Join-Path ([IO.Path]::GetTempPath()) ("tigr-dns-adapter-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory $work | Out-Null
    try {
        Push-Location $work
        & $Daomai install tigr-net | Out-Null
        Pop-Location
        $net = Join-Path $work "modules\tigr-net"
        & $Daomai build --path . --path $net "$root\tests\loopback_server.tg" -o "$work\server.exe"
        if ($LASTEXITCODE -ne 0) { throw "server build failed" }
        & $Daomai build --path . --path $net "$root\tests\test_net_adapter.tg" -o "$work\client.exe"
        if ($LASTEXITCODE -ne 0) { throw "client build failed" }
        $server = Start-Process -FilePath "$work\server.exe" -ArgumentList "15399" -PassThru -WindowStyle Hidden
        Start-Sleep -Milliseconds 800
        $out = & "$work\client.exe" 15399 2>&1 | Out-String
        $line = ($out.Trim() -split "`n")[-1].Trim()
        Write-Host ("{0,-22} {1}" -f "test_net_adapter", $line)
        if ($LASTEXITCODE -ne 0) { $failed++; Write-Host $out }
        if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failed -gt 0) { Write-Host "FAILED: $failed suite(s)"; exit 1 }
Write-Host "all suites passed"
