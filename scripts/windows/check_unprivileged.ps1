<#
.SYNOPSIS
    Negam checks that need NO administrator rights (Windows).

.DESCRIPTION
    1. Builds Negam (CMake + Ninja) unless -SkipBuild is given.
    2. Runs the unit / regression tests (ctest).
    3. Runs the synthetic replay smoke test and checks for dropped events.
    4. Runs the detection benchmark (negam_bench).
    5. Checks the local ETW provider manifests: every keyword, event ID and field
       name that collector_win_etw.c relies on must exist on this Windows build.

    Results are written to test-results\unprivileged-<timestamp>\.
    Exit code 0 = all checks passed, 1 = at least one check failed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\windows\check_unprivileged.ps1
    powershell -ExecutionPolicy Bypass -File scripts\windows\check_unprivileged.ps1 -SkipBuild
#>
[CmdletBinding()]
param(
    [string]$BuildDir = "build",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $RepoRoot

$Stamp  = Get-Date -Format "yyyyMMdd-HHmmss"
$OutDir = Join-Path $RepoRoot "test-results\unprivileged-$Stamp"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Results = New-Object System.Collections.ArrayList
function Add-Result([string]$Name, [string]$Status, [string]$Detail) {
    [void]$Results.Add([pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail })
    $color = "Gray"
    if ($Status -eq "PASS") { $color = "Green" }
    elseif ($Status -eq "FAIL") { $color = "Red" }
    elseif ($Status -eq "WARN") { $color = "Yellow" }
    Write-Host ("[{0}] {1} {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
}

Write-Host "== Negam unprivileged checks ==" -ForegroundColor Cyan
Write-Host "Repo:    $RepoRoot"
Write-Host "Results: $OutDir`n"

# ---------------------------------------------------------------- 1. Build
if (-not $SkipBuild) {
    foreach ($tool in @("cmake", "ninja")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            Add-Result "Tool: $tool" "FAIL" "not found on PATH"
        }
    }
    $buildLog = Join-Path $OutDir "build.log"
    $cache = Join-Path $RepoRoot "$BuildDir\CMakeCache.txt"
    $ErrorActionPreference = "Continue"
    if (-not (Test-Path $cache)) {
        & cmake -S . -B $BuildDir -G Ninja -DCMAKE_BUILD_TYPE=Release *>> $buildLog
    }
    & cmake --build $BuildDir *>> $buildLog
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $warnings = @(Select-String -Path $buildLog -Pattern "warning:" -ErrorAction SilentlyContinue).Count
    if ($buildExit -eq 0) {
        $status = "PASS"
        if ($warnings -gt 0) { $status = "WARN" }
        Add-Result "Build" $status "$warnings compiler warning(s), log: build.log"
    } else {
        Add-Result "Build" "FAIL" "exit $buildExit, see build.log"
    }
}

$NegamExe = Join-Path $RepoRoot "$BuildDir\negam.exe"
$BenchExe = Join-Path $RepoRoot "$BuildDir\negam_bench.exe"
$Config   = Join-Path $RepoRoot "negam.conf.example"

# ---------------------------------------------------------------- 2. ctest
if (Get-Command ctest -ErrorAction SilentlyContinue) {
    $ctestLog = Join-Path $OutDir "ctest.log"
    $ErrorActionPreference = "Continue"
    & ctest --test-dir $BuildDir --output-on-failure *> $ctestLog
    $ctestExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $summary = (Select-String -Path $ctestLog -Pattern "tests passed" | Select-Object -Last 1).Line
    if ($ctestExit -eq 0) { Add-Result "Unit/regression tests" "PASS" $summary }
    else { Add-Result "Unit/regression tests" "FAIL" "$summary (see ctest.log)" }
} else {
    Add-Result "Unit/regression tests" "FAIL" "ctest not found on PATH"
}

# ---------------------------------------------------------------- 3. Replay smoke test
if (Test-Path $NegamExe) {
    $replayErr = Join-Path $OutDir "replay.stderr.txt"
    $ErrorActionPreference = "Continue"
    & $NegamExe --mode replay --source 20000 --quiet 2> $replayErr
    $ErrorActionPreference = "Stop"
    $line = (Get-Content $replayErr | Select-String "mode=replay" | Select-Object -Last 1).Line
    if ($line -match "pushed=(\d+).*dropped=(\d+).*alerts=(\d+)") {
        $pushed = [int64]$Matches[1]; $dropped = [int64]$Matches[2]; $alerts = [int64]$Matches[3]
        if ($pushed -eq 20000 -and $dropped -eq 0) {
            Add-Result "Replay smoke test" "PASS" "20000 events, 0 dropped, $alerts alerts"
        } else {
            Add-Result "Replay smoke test" "FAIL" $line
        }
    } else {
        Add-Result "Replay smoke test" "FAIL" "no summary line (see replay.stderr.txt)"
    }
} else {
    Add-Result "Replay smoke test" "FAIL" "$NegamExe not found"
}

# ---------------------------------------------------------------- 4. Benchmark
if (Test-Path $BenchExe) {
    $benchLog = Join-Path $OutDir "bench.log"
    $ErrorActionPreference = "Continue"
    & $BenchExe --cfg $Config *> $benchLog
    $benchExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($benchExit -eq 0) { Add-Result "Detection benchmark" "PASS" "no false negatives/positives (bench.log)" }
    else { Add-Result "Detection benchmark" "FAIL" "exit $benchExit (see bench.log)" }
} else {
    Add-Result "Detection benchmark" "FAIL" "$BenchExe not found"
}

# ---------------------------------------------------------------- 5. ETW manifest check
# Everything collector_win_etw.c depends on. Fields are checked against the
# newest template version of each event on THIS Windows build.
$Required = @(
    @{ P = "Microsoft-Windows-Kernel-Process";  Id = 1;  F = @("ProcessID", "ParentProcessID", "ImageName", "ProcessTokenIsElevated") },
    @{ P = "Microsoft-Windows-Kernel-Process";  Id = 2;  F = @("ProcessID") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 12; F = @("FileObject", "FileName") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 13; F = @("FileObject") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 14; F = @("FileObject") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 16; F = @("FileObject", "IOSize") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 26; F = @("FileObject", "FilePath") },
    @{ P = "Microsoft-Windows-Kernel-File";     Id = 27; F = @("FileObject", "FilePath") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 10; F = @("PID", "size", "daddr", "dport", "connid") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 12; F = @("PID", "daddr", "dport", "connid") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 13; F = @("PID", "daddr", "dport") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 26; F = @("PID", "size", "daddr", "dport", "connid") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 28; F = @("PID", "daddr", "dport", "connid") },
    @{ P = "Microsoft-Windows-Kernel-Network";  Id = 29; F = @("PID", "daddr", "dport") },
    @{ P = "Microsoft-Windows-Kernel-Registry"; Id = 5;  F = @("KeyName", "ValueName") }
)
$RequiredKeywords = @(
    @{ P = "Microsoft-Windows-Kernel-Process";  K = @(0x10) },
    @{ P = "Microsoft-Windows-Kernel-File";     K = @(0x10, 0x20, 0x80, 0x200, 0x400, 0x800) },
    @{ P = "Microsoft-Windows-Kernel-Network";  K = @(0x10, 0x20) },
    @{ P = "Microsoft-Windows-Kernel-Registry"; K = @(0x100) }
)

$manifestLog = Join-Path $OutDir "etw-manifest.txt"
$providerCache = @{}
function Get-Provider([string]$Name) {
    if (-not $providerCache.ContainsKey($Name)) {
        $providerCache[$Name] = Get-WinEvent -ListProvider $Name -ErrorAction Stop
    }
    return $providerCache[$Name]
}

$manifestFailures = 0
foreach ($req in $Required) {
    try {
        $prov = Get-Provider $req.P
        $evt = $prov.Events | Where-Object { $_.Id -eq $req.Id } | Sort-Object Version | Select-Object -Last 1
        if (-not $evt) {
            $manifestFailures++
            Add-Content $manifestLog ("MISSING event {0} id={1}" -f $req.P, $req.Id)
            continue
        }
        $fields = @(([xml]$evt.Template).template.data | ForEach-Object { $_.name })
        Add-Content $manifestLog ("{0} id={1} v{2}: {3}" -f $req.P, $req.Id, $evt.Version, ($fields -join ","))
        foreach ($f in $req.F) {
            if ($fields -cnotcontains $f) {
                $manifestFailures++
                Add-Content $manifestLog ("  MISSING field '{0}' (case-sensitive)" -f $f)
            }
        }
    } catch {
        $manifestFailures++
        Add-Content $manifestLog ("ERROR reading {0}: {1}" -f $req.P, $_.Exception.Message)
    }
}
foreach ($req in $RequiredKeywords) {
    try {
        $prov = Get-Provider $req.P
        $have = @($prov.Keywords | ForEach-Object { [int64]$_.Value })
        foreach ($k in $req.K) {
            if ($have -notcontains [int64]$k) {
                $manifestFailures++
                Add-Content $manifestLog ("MISSING keyword 0x{0:X} in {1}" -f $k, $req.P)
            }
        }
    } catch {
        $manifestFailures++
        Add-Content $manifestLog ("ERROR reading keywords of {0}: {1}" -f $req.P, $_.Exception.Message)
    }
}
if ($manifestFailures -eq 0) {
    Add-Result "ETW manifest (events, fields, keywords)" "PASS" "all present (etw-manifest.txt)"
} else {
    Add-Result "ETW manifest (events, fields, keywords)" "FAIL" "$manifestFailures problem(s), see etw-manifest.txt"
}

# ---------------------------------------------------------------- Summary
$Results | Format-Table -AutoSize | Out-String -Width 200 | Set-Content (Join-Path $OutDir "summary.txt")
Write-Host "`n== Summary ==" -ForegroundColor Cyan
$Results | Format-Table -AutoSize
Write-Host "Saved to $OutDir"

if (@($Results | Where-Object { $_.Status -eq "FAIL" }).Count -gt 0) { exit 1 }
exit 0
