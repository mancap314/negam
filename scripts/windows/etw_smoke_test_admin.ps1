<#
.SYNOPSIS
    Live ETW smoke test for Negam. MUST be run from an elevated (Administrator) PowerShell.

.DESCRIPTION
    Starts negam.exe in ETW mode (alert-only, containment OFF, raw events on), then
    triggers a series of harmless actions that should each produce a specific alert
    or raw event. Finally it checks the output and prints PASS / FAIL / SKIP per check
    plus negam's counters (lost events, unresolved paths, unmatched sends).

    All actions are harmless and cleaned up afterwards:
      - R001  a copy of powershell.exe named w3wp.exe (in a temp folder) starts cmd.exe
      - R002  a copy of powershell.exe in a temp folder makes an HTTPS GET request
      - R003  writes, then deletes, a value under HKCU\...\CurrentVersion\Run
              (pointing to a non-existent file)
      - R004  runs "vssadmin list shadows" (read-only)
      - R005  creates 30 .txt files in a folder under your user profile (R005 ignores
              AppData, so not %TEMP%) and renames them to *.txt.locked (expects CRITICAL)
      - R007  one process makes TCP connects to 40 local listeners on this PC's LAN IPv4
              (ports -ScanBasePort..+39; ETW only logs completed connects)
      - R008  one process connects to the first listener every 2 s, 10 times
      - R007  (filtered) 30 unanswered SYNs to 192.0.2.1 (TEST-NET-1), seen via SYN retries
      - R011  copies an .exe through a temporary SMB share on this PC's LAN IP (removed after);
              also checks that the earlier LOCAL .exe copies did not raise R011
      - R010  runs "netsh interface show interface" (read-only)
      - IPv6  one TCP connect to an IPv6 host (skipped if no IPv6 route)
      - R006  OPTIONAL: uploads 12 MiB of random data to -UploadUrl (a server YOU control)

    Network note: R002 and the IPv6 check contact -NetTestUrl / -IPv6Host on the
    internet (plain GET / TCP connect). Use -SkipInternet to skip them.

    Results go to test-results\etw-smoke-<timestamp>\.

.EXAMPLE
    # From an elevated PowerShell in the repo root:
    powershell -ExecutionPolicy Bypass -File scripts\windows\etw_smoke_test_admin.ps1

    # Include the R006 exfiltration test against your own server:
    powershell -ExecutionPolicy Bypass -File scripts\windows\etw_smoke_test_admin.ps1 -UploadUrl http://192.168.1.50:8080/upload
#>
[CmdletBinding()]
param(
    [string]$BuildDir   = "build",
    [int]$Duration      = 150,
    [string]$NetTestUrl = "https://example.com",
    [string]$IPv6Host   = "ipv6.google.com",
    [string]$UploadUrl  = "",
    [int]$ScanBasePort  = 47100,
    [switch]$SkipInternet
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------- Pre-flight
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "This script must run in an elevated PowerShell (Run as Administrator)." -ForegroundColor Red
    exit 2
}

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $RepoRoot
$NegamExe = Join-Path $RepoRoot "$BuildDir\negam.exe"
$Config   = Join-Path $RepoRoot "negam.conf.example"
if (-not (Test-Path $NegamExe)) {
    Write-Host "negam.exe not found at $NegamExe. Run scripts\windows\check_unprivileged.ps1 first." -ForegroundColor Red
    exit 2
}
if ((Get-Content $Config) -match '^\s*enable_containment\s*=\s*(true|1|yes)') {
    Write-Host "negam.conf.example has enable_containment = true. Set it to false before running this test." -ForegroundColor Red
    exit 2
}

$Stamp   = Get-Date -Format "yyyyMMdd-HHmmss"
$OutDir  = Join-Path $RepoRoot "test-results\etw-smoke-$Stamp"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutFile = Join-Path $OutDir "events.jsonl"
$ErrFile = Join-Path $OutDir "negam.stderr.txt"

$WorkDir = Join-Path $env:TEMP "negam-smoke-$Stamp"
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$PsExe   = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$RunKey  = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$RunVal  = "NegamSmokeTest"

$Results = New-Object System.Collections.ArrayList
function Add-Result([string]$Name, [string]$Status, [string]$Detail) {
    [void]$Results.Add([pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail })
}

# Run a PowerShell snippet in a separate (hidden) process so each test gets its own PID.
function Start-Snippet([string]$Script, [string]$Exe = $PsExe, [switch]$NoWait) {
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script))
    $p = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
        -ArgumentList @("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $enc)
    if (-not $NoWait) { $p.WaitForExit() }
    return $p
}

Write-Host "== Negam live ETW smoke test ==" -ForegroundColor Cyan
Write-Host "Results: $OutDir"
Write-Host "Temp:    $WorkDir"
Write-Host "Negam runs for $Duration s. Avoid heavy activity on this machine meanwhile.`n"

$negam = $null
try {
    # ------------------------------------------------------------ Start negam
    $negam = Start-Process -FilePath $NegamExe -PassThru -WindowStyle Hidden `
        -RedirectStandardError $ErrFile `
        -ArgumentList @("--mode", "etw", "--cfg", "`"$Config`"", "--raw", "--out", "`"$OutFile`"", "--duration", "$Duration")
    Start-Sleep -Seconds 5
    if ($negam.HasExited) {
        Write-Host "negam.exe exited immediately. stderr:" -ForegroundColor Red
        Get-Content $ErrFile
        exit 1
    }
    Write-Host "negam.exe running (PID $($negam.Id))."

    # ------------------------------------------------------------ R001: w3wp.exe -> cmd.exe
    Write-Host "R001: fake w3wp.exe starts cmd.exe"
    $fakeW3wp = Join-Path $WorkDir "w3wp.exe"
    Copy-Item $PsExe $fakeW3wp
    Start-Snippet -Exe $fakeW3wp -Script 'cmd.exe /c echo negam-r001 | Out-Null' | Out-Null

    # ------------------------------------------------------------ R002: temp binary + network
    if (-not $SkipInternet) {
        Write-Host "R002: temp-folder binary makes an HTTPS request to $NetTestUrl"
        $tmpNet = Join-Path $WorkDir "negam-tmpnet.exe"
        Copy-Item $PsExe $tmpNet
        Start-Snippet -Exe $tmpNet -Script "try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 '$NetTestUrl' | Out-Null } catch {}" | Out-Null
    }

    # ------------------------------------------------------------ R003: Run key write
    Write-Host "R003: write + delete HKCU Run value '$RunVal'"
    Start-Snippet -Script "New-ItemProperty -Path '$RunKey' -Name '$RunVal' -Value 'C:\negam-smoke-test-does-not-exist.exe' -PropertyType String -Force | Out-Null; Start-Sleep -Milliseconds 500; Remove-ItemProperty -Path '$RunKey' -Name '$RunVal' -ErrorAction SilentlyContinue" | Out-Null

    # ------------------------------------------------------------ R004 / R010: name-based exec rules
    Write-Host "R004: vssadmin list shadows (read-only)"
    Start-Process -FilePath "vssadmin.exe" -ArgumentList "list", "shadows" -WindowStyle Hidden -Wait
    Write-Host "R010: netsh interface show interface (read-only)"
    Start-Process -FilePath "netsh.exe" -ArgumentList "interface", "show", "interface" -WindowStyle Hidden -Wait

    # ------------------------------------------------------------ R005: rename burst
    Write-Host "R005: create 30 files, rename them to *.locked"
    $r5 = Join-Path $env:USERPROFILE "negam-smoke-r005-$Stamp"
    New-Item -ItemType Directory -Force -Path $r5 | Out-Null
    1..30 | ForEach-Object { Set-Content -Path (Join-Path $r5 "doc$_.txt") -Value "negam smoke test $_" }
    Start-Sleep -Seconds 1
    $r5p = Start-Snippet -Script "Get-ChildItem '$r5' -Filter *.txt | ForEach-Object { Rename-Item `$_.FullName (`$_.Name + '.locked') }"

    # ------------------------------------------------------------ R007/R008 targets
    # Kernel-Network only logs a connect (event 12/28) once the handshake completes:
    # attempts to closed/filtered ports are not visible. So we connect to listeners
    # on this machine's own LAN IPv4 address (not loopback, which Negam ignores).
    $LanIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.AddressState -eq 'Preferred' } |
        Select-Object -First 1 -ExpandProperty IPAddress
    $Listeners = @()
    if ($LanIp) {
        foreach ($port in $ScanBasePort..($ScanBasePort + 39)) {
            try {
                $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Parse($LanIp), $port)
                $l.Start(64); $Listeners += $l
            } catch {}
        }
        Write-Host "Started $($Listeners.Count) listeners on ${LanIp}:$ScanBasePort-$($ScanBasePort + 39)"
    }

    # ------------------------------------------------------------ R007: port fan-out
    $r7 = $null
    if ($Listeners.Count -ge 30) {
        Write-Host "R007: TCP connects to 40 ports on $LanIp"
        $r7 = Start-Snippet -Script @"
foreach (`$p in $ScanBasePort..$($ScanBasePort + 39)) {
    `$c = New-Object System.Net.Sockets.TcpClient
    try { `$c.Connect('$LanIp', `$p) } catch {}
    `$c.Close()
    Start-Sleep -Milliseconds 30
}
"@
    } else {
        Add-Result "R007_NET_SCAN" "SKIP" "no LAN IPv4 address or listeners could not start"
    }

    # ------------------------------------------------------------ IPv6
    $ipv6Pid = $null
    if (-not $SkipInternet) {
        $aaaa = $null
        try { $aaaa = [System.Net.Dns]::GetHostAddresses($IPv6Host) | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' } | Select-Object -First 1 } catch {}
        if ($aaaa) {
            Write-Host "IPv6: TCP connect to $IPv6Host [$aaaa]:443"
            $p6 = Start-Snippet -Script "try { `$c = New-Object System.Net.Sockets.TcpClient([System.Net.Sockets.AddressFamily]::InterNetworkV6); [void]`$c.ConnectAsync('$aaaa', 443).Wait(5000); `$c.Close() } catch {}"
            $ipv6Pid = $p6.Id
        } else {
            Add-Result "IPv6 connect event" "SKIP" "no AAAA address for $IPv6Host"
        }
    }

    # ------------------------------------------------------------ R006 (optional)
    if ($UploadUrl -ne "") {
        Write-Host "R006: uploading 12 MiB of random data to $UploadUrl"
        $blob = Join-Path $WorkDir "upload.bin"
        $bytes = New-Object byte[] (12MB); (New-Object Random).NextBytes($bytes); [IO.File]::WriteAllBytes($blob, $bytes)
        Start-Process -FilePath "curl.exe" -ArgumentList "-s", "-m", "60", "-o", "NUL", "-X", "POST", "--data-binary", "@$blob", $UploadUrl -WindowStyle Hidden -Wait
    } else {
        Add-Result "R006_EXFIL_SPIKE" "SKIP" "no -UploadUrl given"
    }

    # ------------------------------------------------------------ R008: beacon
    if ($Listeners.Count -ge 1) {
        Write-Host "R008: 10 TCP connects to ${LanIp}:$ScanBasePort, every 2 s (~20 s)"
        $r8 = Start-Snippet -Script @"
foreach (`$i in 1..10) {
    `$c = New-Object System.Net.Sockets.TcpClient
    try { `$c.Connect('$LanIp', $ScanBasePort) } catch {}
    `$c.Close()
    Start-Sleep -Seconds 2
}
"@
    } else {
        Add-Result "R008_C2_BEACON" "SKIP" "no LAN IPv4 listener"
    }
    foreach ($l in $Listeners) { try { $l.Stop() } catch {} }

    # ------------------------------------------------------------ R007 against filtered ports
    # 192.0.2.1 (TEST-NET-1) never answers, so these SYNs are retransmitted. Negam reports
    # each such attempt from its first SYN retry (Kernel-Network event 16).
    Write-Host "R007 (filtered): 30 parallel SYNs to 192.0.2.1, held 4 s so they retry"
    $r7f = Start-Snippet -Script @'
$cs = foreach ($p in 1..30) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { [void]$c.BeginConnect('192.0.2.1', 8000 + $p, $null, $null) } catch {}
    $c
}
Start-Sleep -Seconds 4
foreach ($c in $cs) { $c.Close() }
'@

    # ------------------------------------------------------------ R011: executable dropped over SMB
    # Runs LAST: R011's System-write check is armed for 5 minutes after inbound SMB, and the
    # local copies made by earlier tests (w3wp.exe, negam-tmpnet.exe) must NOT alert.
    # A temporary share on a Temp folder is used, because local accounts are usually
    # refused on C$ over the network (remote UAC).
    $SmbShare = "NegamSmoke$Stamp"
    $SmbDir   = Join-Path $WorkDir "smb"
    $SmbOk    = $false
    if ($LanIp) {
        try {
            New-Item -ItemType Directory -Force -Path $SmbDir | Out-Null
            New-SmbShare -Name $SmbShare -Path $SmbDir -FullAccess "Everyone" -ErrorAction Stop | Out-Null
            $SmbOk = $true
        } catch {
            Add-Result "R011_LATERAL_SMB (SMB drop)" "SKIP" "could not create a temporary SMB share: $($_.Exception.Message)"
        }
    }
    if ($SmbOk) {
        Write-Host "R011: copy an .exe to \\$LanIp\$SmbShare (written locally by System)"
        Start-Snippet -Script "Copy-Item '$PsExe' '\\$LanIp\$SmbShare\negam-r011.exe'; Start-Sleep -Seconds 1" | Out-Null
        Start-Sleep -Seconds 2
        Remove-SmbShare -Name $SmbShare -Force -ErrorAction SilentlyContinue
    }

    # ------------------------------------------------------------ Wait for negam to finish
    $remaining = $Duration - [int]((Get-Date) - $negam.StartTime).TotalSeconds
    Write-Host "`nAll actions done. Waiting ~$([Math]::Max($remaining,0)) s for negam to finish..."
    if (-not $negam.WaitForExit(($Duration + 60) * 1000)) {
        Write-Host "negam.exe did not exit in time, stopping it." -ForegroundColor Yellow
        Stop-Process -Id $negam.Id -Force
        & logman stop NegamRealtimeETW -ets 2>$null | Out-Null
    }
}
finally {
    Remove-ItemProperty -Path $RunKey -Name $RunVal -ErrorAction SilentlyContinue
    if ($SmbShare) { Remove-SmbShare -Name $SmbShare -Force -ErrorAction SilentlyContinue }
    if ($negam -and -not $negam.HasExited) {
        Stop-Process -Id $negam.Id -Force -ErrorAction SilentlyContinue
        & logman stop NegamRealtimeETW -ets 2>$null | Out-Null
    }
    Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
    if ($r5) { Remove-Item -Recurse -Force $r5 -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- Analyse
if (-not (Test-Path $OutFile)) {
    Write-Host "No output file produced. stderr:" -ForegroundColor Red
    Get-Content $ErrFile
    exit 1
}

$alerts = @(Select-String -Path $OutFile -Pattern '"kind":"alert"' | ForEach-Object { $_.Line | ConvertFrom-Json })
function Test-Alert([string]$Name, [string[]]$Rules, [scriptblock]$Filter, [string]$Hint) {
    $hit = @($alerts | Where-Object { $Rules -contains $_.rule } | Where-Object $Filter)
    if ($hit.Count -gt 0) {
        $a = $hit[0]
        Add-Result $Name "PASS" ("{0} exe={1} parent={2} detail={3}" -f $a.rule, $a.exe, $a.parent, $a.detail)
    } else {
        Add-Result $Name "FAIL" $Hint
    }
}

Test-Alert "R001_WEBSHELL_SPAWN" @("R001_WEBSHELL_SPAWN") { $_.parent -eq "w3wp.exe" -or $_.exe -eq "cmd.exe" } "no R001 for w3wp.exe -> cmd.exe"
if (-not $SkipInternet) {
    Test-Alert "R002_TMP_EXEC_NET" @("R002_TMP_EXEC_NET") { $_.exe -eq "negam-tmpnet.exe" } "no R002 for negam-tmpnet.exe"
} else {
    Add-Result "R002_TMP_EXEC_NET" "SKIP" "-SkipInternet"
}
Test-Alert "R003_PERSISTENCE (registry)" @("R003_PERSISTENCE") { $_.detail -match $RunVal -or $_.detail -match 'currentversion\\run' } "no R003 for the Run key write"
Test-Alert "R004_CRED_BACKUP" @("R004_CRED_BACKUP") { $_.exe -eq "vssadmin.exe" } "no R004 for vssadmin.exe"
Test-Alert "R005_RANSOMWARE (CRITICAL)" @("R005_RANSOMWARE") { $_.pid -eq $r5p.Id -and $_.severity -eq "CRITICAL" } "no CRITICAL R005 for the rename process"
if ($r7) { Test-Alert "R007_NET_SCAN" @("R007_NET_SCAN") { $_.pid -eq $r7.Id } "no R007 for 40-port fan-out" }
if ($r8) { Test-Alert "R008_C2_BEACON" @("R008_C2_BEACON") { $_.pid -eq $r8.Id } "no R008 for 2 s beacon" }
Test-Alert "R007_NET_SCAN (filtered ports, SYN retry)" @("R007_NET_SCAN") { $_.pid -eq $r7f.Id } "no R007 for 30 unanswered SYNs (check 'SYN-retry connects' in stderr)"
Test-Alert "R010_LOLBIN_ABUSE" @("R010_LOLBIN_ABUSE") { $_.exe -eq "netsh.exe" } "no R010 for netsh.exe"
if ($SmbOk) {
    Test-Alert "R011_LATERAL_SMB (SMB drop)" @("R011_LATERAL_SMB") { $_.pid -eq 4 -and $_.detail -match 'negam-r011' -and $_.detail -notmatch 'Mup' } "no R011 for System writing negam-r011.exe (check 'inbound SMB accepts' in stderr)"
}
$localR011 = @($alerts | Where-Object { $_.rule -eq "R011_LATERAL_SMB" -and $_.pid -eq 4 -and $_.detail -notmatch 'negam-r011' })
if ($localR011.Count -eq 0) {
    Add-Result "R011 no alert on local copies" "PASS" "no System R011 for the w3wp.exe / negam-tmpnet.exe copies"
} else {
    Add-Result "R011 no alert on local copies" "FAIL" ("{0} System R011 alert(s), first: {1}" -f $localR011.Count, $localR011[0].detail)
}
if ($UploadUrl -ne "") {
    Test-Alert "R006_EXFIL_SPIKE" @("R006_EXFIL_SPIKE") { $_.exe -eq "curl.exe" } "no R006 for 12 MiB upload"
}

# Raw-event checks
if ($ipv6Pid) {
    $v6 = @(Select-String -Path $OutFile -Pattern '"type":"net_connect"' | ForEach-Object { $_.Line | ConvertFrom-Json } |
            Where-Object { ($_.flags -band 1) -ne 0 })
    if ($v6.Count -gt 0) { Add-Result "IPv6 connect event" "PASS" ("{0} IPv6 connects, e.g. pid={1} dst={2}:{3}" -f $v6.Count, $v6[0].pid, $v6[0].dst_ip, $v6[0].dst_port) }
    else { Add-Result "IPv6 connect event" "FAIL" "no net_connect with IPV6 flag" }
}

# Informational samples answering open questions
$regSample    = @(Select-String -Path $OutFile -Pattern $RunVal | Select-Object -First 3 | ForEach-Object { $_.Line })
$renameSample = @(Select-String -Path $OutFile -Pattern '"type":"file_rename"' | Select-String '\.locked' | Select-Object -First 3 | ForEach-Object { $_.Line })
$deleteCount  = @(Select-String -Path $OutFile -Pattern '"type":"file_delete"').Count
$renameCount  = @(Select-String -Path $OutFile -Pattern '"type":"file_rename"').Count

# Background noise: alerts NOT caused by this script (possible false positives)
$known = @("w3wp.exe", "cmd.exe", "negam-tmpnet.exe", "vssadmin.exe", "netsh.exe", "curl.exe")
$noise = @($alerts | Where-Object { $known -notcontains $_.exe -and $_.exe -ne "powershell.exe" -and
                                     -not ($_.rule -eq "R011_LATERAL_SMB" -and $_.pid -eq 4 -and $_.detail -match 'negam-r011') })

$stderrText = Get-Content $ErrFile -Raw

# ---------------------------------------------------------------- Report
$report = New-Object System.Text.StringBuilder
[void]$report.AppendLine("== Negam ETW smoke test $Stamp ==")
[void]$report.AppendLine(($Results | Format-Table -AutoSize | Out-String -Width 250))
[void]$report.AppendLine("-- negam stderr (counters) --")
[void]$report.AppendLine($stderrText)
[void]$report.AppendLine("-- Registry KeyName format (raw reg_write events containing '$RunVal') --")
if ($regSample.Count -gt 0) { $regSample | ForEach-Object { [void]$report.AppendLine($_) } } else { [void]$report.AppendLine("(none)") }
[void]$report.AppendLine("`n-- File rename samples (does detail show the NEW .locked name?) --")
if ($renameSample.Count -gt 0) { $renameSample | ForEach-Object { [void]$report.AppendLine($_) } } else { [void]$report.AppendLine("(none with .locked)") }
[void]$report.AppendLine("file_rename events: $renameCount, file_delete events: $deleteCount")
[void]$report.AppendLine("`n-- Alerts per rule --")
$alerts | Group-Object rule | Sort-Object Count -Descending | ForEach-Object { [void]$report.AppendLine(("{0,6}  {1}" -f $_.Count, $_.Name)) }
[void]$report.AppendLine("`n-- Possible false positives (alerts from processes this script did not start): $($noise.Count) --")
$noise | Group-Object rule, exe | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object { [void]$report.AppendLine(("{0,6}  {1}" -f $_.Count, $_.Name)) }

$reportText = $report.ToString()
$reportText | Set-Content (Join-Path $OutDir "summary.txt")
Write-Host ""
Write-Host $reportText
Write-Host "Saved to $OutDir (events.jsonl can be large; summary.txt is the part to share)."

if (@($Results | Where-Object { $_.Status -eq "FAIL" }).Count -gt 0) { exit 1 }
exit 0
