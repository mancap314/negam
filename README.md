# Negam

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Language: C11](https://img.shields.io/badge/Language-C11-00599C.svg)](CMakeLists.txt)
[![Platforms: Linux | Windows](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows-lightgrey.svg)](#building)
[![Status: Alpha](https://img.shields.io/badge/Status-Alpha-orange.svg)](#known-limitations)

**A small, auditable, fully offline behaviour sensor for Linux and Windows servers.**

Negam watches process, file, network and registry activity through the operating system's own tracing facilities (eBPF on Linux, ETW on Windows). It applies a short list of readable behavioural rules and writes alerts as JSON Lines that you can forward to the SIEM you already run. It sends nothing to any vendor or cloud service.

> **Status: alpha.** Negam has unit tests, regression tests, a benchmark harness, and a live-validated Linux eBPF collector (Debian 12 / Linux 6.1, 13 hooks, `R001`–`R008` verified with `dropped=0`), but it has **not yet been validated on production systems**. Long-term false-positive rates are unmeasured. Don't rely on it as your only protection.

---

## What Negam is, and what it isn't

**Negam is:**
- a **complement** to your existing endpoint protection: a second, independent layer with different blind spots
- a **Linux-first** sensor. Linux servers ship with no behavioural detection by default, and that's where Negam's flagship rule (web server spawning a shell) matters most.
- **one alert format for both Linux and Windows**, so a small team can monitor mixed servers through one pipeline
- **fully offline**: no telemetry, no file uploads, no account
- **readable**: about 3,500 lines of C11 with no runtime dependencies beyond the OS (and libbpf on Linux). Every rule fits on a screen.

**Negam is not:**
- a replacement for Microsoft Defender, a commercial EDR or antivirus
- an endpoint management product: there's no central console, remote deployment or automatic updates (yet)
- hardened against an attacker with admin/root rights, who can currently just stop it

## When to use it

| Situation | Negam is a good fit? |
| :--- | :--- |
| Linux web/application servers with no behavioural monitoring | **Yes.** This is the main use case. |
| Mixed Linux + Windows servers feeding one SIEM | **Yes.** Same rules, same JSONL schema. |
| Environments that restrict telemetry to vendors (data-sovereignty requirements) | **Yes.** Nothing leaves the machine. |
| Windows machines already running Defender | **As a second layer only.** Keep Defender. |
| Teaching, research, or learning how ETW/eBPF detection works | **Yes.** The code is small enough to read end to end. |
| Ordinary desktops or laptops | **No.** Defender (or your existing EDR) is the better tool. |

## How it compares

These are fair comparisons with tools you may already use. Negam's resource figures are **not yet measured** against them; a side-by-side benchmark is on the roadmap.

| Tool | What it is | How Negam differs |
| :--- | :--- | :--- |
| **Microsoft Defender Antivirus / for Endpoint** | Built-in antivirus with behaviour and cloud-assisted detection; full EDR with a paid licence | Far stronger detection on Windows. Negam is offline, auditable, and covers Linux with the same rules. Use both. |
| **Sysmon + Wazuh / Elastic** | Free, mature telemetry plus a SIEM with large rule sets | Much broader coverage. Negam does detection on the machine with a fixed memory budget and no extra agent stack. |
| **Falco / Tetragon** | Open-source eBPF runtime security for Linux and Kubernetes (CNCF projects) | More mature on Linux, with rich rule languages. Negam is smaller, has no rule engine to learn, and also runs on Windows. |

If one of those tools already covers your needs, it is probably the better choice today.

---

## How it works

```text
 Linux: eBPF (libbpf CO-RE)      Windows: real-time ETW       Synthetic generator
             \                            |                          /
              +---------------------------+-------------------------+
                                          v
                 Fixed-size 128-byte event (path hash, path flags, PIDs, ...)
                                          |
                                          v
                Pre-allocated lock-free ring buffer (drops on overload)
                                          |
                                          v
        +----------------------------------------------------------------+
        |  Detection core (single thread, no per-event heap allocation)  |
        |   - process table seeded from running processes at startup     |
        |   - parent/child taint tracking (fork, exec, PID reuse)        |
        |   - 12 behavioural rules + per-rule alert cooldown             |
        +----------------------------------------------------------------+
                                          |
                                          v
              JSONL alerts (flushed per alert) + optional containment
```

- **Fixed memory budget.** All tables are allocated at startup: about 12 MiB for the event ring buffer and about 3 MiB for the 16,384-entry process table, plus small fixed caches. Memory doesn't grow with load. Under overload, events are dropped and counted, and the host is never blocked.
- **Full-path classification.** The collectors classify each full path (temporary directory, persistence location, credential store) *before* it's shortened for storage, and pass the result as flags. Long or deeply nested paths can't hide from the path rules.
- **Process provenance.** Taint (for example "descends from a web server" or "started from a temp directory") passes down the process tree. It survives `fork`, `exec` and daemonizing, and is reset when a PID is reused.

## Detection rules

| Rule | Severity | Detects | Linux | Windows |
| :--- | :--- | :--- | :---: | :---: |
| `R001_WEBSHELL_SPAWN` | CRITICAL | A web/service host (`nginx`, `httpd`, `php-fpm`, `java`, `w3wp.exe`, Office, WMI, UAC-bypass hosts) spawning a shell or interpreter | ✓ | ✓ |
| `R002_TMP_EXEC_NET` | HIGH | A process started from `/tmp`, `/var/tmp`, `/dev/shm`, `memfd:`, `\Temp\` or `\Users\Public\` making outbound connections | ✓ | ✓ |
| `R003_PERSISTENCE` | HIGH | Writes to cron, systemd, sudoers, PAM, `authorized_keys`, `ld.so.preload`; Run keys, Startup folder, IFEO, service `ImagePath`/`Start`/`ServiceDll` | ✓ | ✓ |
| `R004_CRED_BACKUP` | CRITICAL | Backup-wipe or credential tools (`vssadmin`, `wbadmin`, `bcdedit`); modification of credential stores (`/etc/shadow`, `NTDS.dit`, SAM, LSASS); memory dumps (`.dmp`) in temp directories (except Windows Error Reporting's own crash dumps) | ✓ | ✓ |
| `R005_RANSOMWARE` | CRITICAL / HIGH / MEDIUM | Bursts on user files (documents, pictures, media, archives, databases, disk images) in 8 or more distinct files within a time window. **CRITICAL:** 8 or more files get an extra extension (`report.pdf.locked`). **HIGH:** many documents rewritten *and* many renamed or deleted. **MEDIUM:** mass writing or deleting of documents. Files in OS, program and application-state folders (`AppData`, `ProgramData`, `Program Files`, dot-directories such as `.git`, `/usr`, caches) are not counted, and repeated writes to the same file count once | ✓ | ✓ |
| `R006_EXFIL_SPIKE` | HIGH | Outbound TCP data volume above a threshold (default 10 MiB per 10 s) from one process | ✓ | ✓ |
| `R007_NET_SCAN` | MEDIUM | One process connecting to many distinct destination IP/port pairs | ✓ | ✓ |
| `R008_C2_BEACON` | HIGH | Periodic, low-jitter outbound connections (streaming mean/variance per destination) | ✓ | ✓ |
| `R009_HOST_BURST` | CRITICAL | Host-wide burst of deleted documents or documents given an extra extension, across many processes | ✓ | ✓ |
| `R010_LOLBIN_ABUSE` | HIGH | Execution of high-risk Windows built-in tools (`mshta`, `bitsadmin`, `esentutl`, `ntdsutil`, `auditpol`, `netsh`, `procdump`) | – | ✓ |
| `R011_LATERAL_SMB` | HIGH | Writes to SMB admin shares (`C$`, `ADMIN$`) or executables written to a local disk by the System process (the SMB server) within 5 minutes of an inbound SMB connection from another host | – | ✓ |
| `R012_SUSPICIOUS_CMD` | HIGH / CRITICAL | Obfuscated PowerShell, reverse-shell or credential-dumping command lines | Sysmon replay only ¹ | Sysmon replay only ¹ |

¹ Live ETW and eBPF events carry no command line, so R012 currently fires only when replaying Sysmon data with `negam_bench --sysmon`.

All rules are in [src/core/detect.c](src/core/detect.c).

## Alert format

One JSON object per line, flushed immediately:

```json
{"kind":"alert","ts_ns":1767052800123456789,"rule":"R001_WEBSHELL_SPAWN","severity":"CRITICAL","title":"Web/service process spawned shell or interpreter","pid":4242,"ppid":4100,"exe":"sh","parent":"nginx","risk":80,"contained":false,"detail":"/usr/bin/sh"}
```

Timestamps are Unix epoch nanoseconds on both Linux (eBPF) and Windows (ETW).

---

## Building

Requirements: CMake 3.16+ and a C11 compiler (GCC, Clang, MinGW-w64 or MSVC).

### Windows

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### Linux

```bash
# Core, tests and synthetic generator
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# With the eBPF collector (kernel 5.8+ with BTF, libbpf, clang, bpftool)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DNEGAM_ENABLE_EBPF=ON
cmake --build build
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -Iinclude -c src/os/bpf/negam.bpf.c -o negam.bpf.o
```

## Running

```bash
# Smoke test with synthetic events (no privileges needed)
./build/negam --mode replay --source 500

# Live monitoring on Linux (root required)
sudo ./build/negam --mode ebpf --source ./negam.bpf.o --cfg negam.conf.example --out alerts.jsonl

# Live monitoring on Windows (run as Administrator)
.\build\negam.exe --mode etw --cfg negam.conf.example --out alerts.jsonl
```

| Option | Meaning |
| :--- | :--- |
| `--mode replay\|etw\|ebpf` | Event source (default `replay`, the synthetic generator) |
| `--source <str>` | Source parameter: number of synthetic events, or path to `negam.bpf.o` |
| `--cfg <path>` | Detection configuration file |
| `--out <path\|->` | Alert output file (default `-`, stdout) |
| `--duration <sec>` | Stop after N seconds (default: run until Ctrl+C) |
| `--raw` | Also write every raw event (verbose) |
| `--contain` | Suspend the offending process on alerts that recommend containment (see warning below) |
| `--quiet` | Write no output, print statistics only |

At exit, Negam prints counters to stderr: events pushed, processed and dropped, alerts emitted and suppressed. On Windows it also prints ETW lost events and unresolved file paths. **Check these during evaluation.**

> ⚠️ **Containment is off by default, and should stay off** until you have measured false positives on your own systems. It suspends processes based on behavioural rules, and a false positive will freeze a legitimate application.

## Configuration

See [negam.conf.example](negam.conf.example). Invalid values are rejected with a warning and the default is kept.

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `window_sec` | 10 | Length of the behaviour counting window |
| `alert_cooldown_sec` | 600 | Suppress repeated alerts for the same process and rule (a higher severity still gets through) |
| `ransomware_ops_thresh` / `ransomware_del_thresh` | 40 / 15 | R005 per window: document writes+deletes for MEDIUM / document writes *and* renames+deletes for HIGH (also deletes alone for MEDIUM) |
| `exfil_mb_thresh` | 10 | Outbound MiB per window for R006 |
| `scan_fanout_thresh` | 16 | Distinct destinations per window for R007 |
| `beacon_min_samples` / `beacon_max_cv` | 8 / 0.15 | Minimum intervals and maximum jitter for R008 |
| `host_burst_thresh` | 120 | Host-wide document deletes and extension appends per window for R009 |
| `enable_containment` | false | Same as `--contain` |
| `allow_exe` | – | Allowlist a binary by **full path** (repeatable) |

The allowlist matches full, normalised paths only, so a bare name like `rsync` is rejected. It never suppresses CRITICAL alerts.

## Testing and benchmarking

```bash
ctest --test-dir build --output-on-failure            # unit + regression tests
./build/negam_bench --cfg negam.conf.example          # attack scenarios + throughput
./build/negam_bench --sysmon dataset.json --cfg negam.conf.example   # replay OTRF/Sysmon JSONL
```

The regression tests cover PID reuse, `exec`/daemonize/fork-exec taint tracking, deep-path evasion, alert dedup collisions, and parity between the BPF and userspace path hashes.

---

## Known limitations

Being explicit about these is part of the project's approach.

- **Not validated in production.** Long-term false-positive rates are not yet measured. A first 10.5-hour run on a Windows developer PC produced 205 alerts, 186 of them R005 on application state (AI tool memory files, Windows services, OBS, Edge, installers); R005/R009 were redesigned to count only user files in response, and the run has to be repeated.
- **R005 trade-offs.** Files in OS, program and application-state folders (`AppData`, `ProgramData`, dot-directories, `/usr`, `/var/lib/docker`, ...) are not counted, so ransomware that only encrypts those is missed; real ransomware also goes through user documents and shares, which are counted. Only known document/media/archive/database extensions count for writes and deletes. Moving 15+ documents to another drive (copy, then delete) looks like "rewritten and deleted" and can raise a HIGH alert.
- **No self-protection.** A local administrator or root can stop Negam.
- **Name-based rules can be evaded** by copying or renaming a binary (for example a shell under another name).
- **Linux:** file paths for open/unlink/rename events are recorded as passed to the system call (relative paths aren't resolved yet).
- **Windows:** no command lines from ETW (R012). Registry key names come from a cache of key opens, so writes through a key handle opened before Negam started are reported with the value name only (counted as `unresolved registry keys` at exit). Connects to closed ports (answered by RST) are invisible to ETW; filtered ports are seen through SYN retries. Paging writes (cache-manager flushes, memory-mapped file writes) are ignored, so ransomware that encrypts only through mapped views is seen by its renames and deletes, not its writes.
- **Network (R006):** only TCP sends on outbound connections opened *after* Negam starts are counted (UDP/QUIC, DNS tunnelling, and pre-existing connections are not counted yet).
- **Detection windows are fixed, not sliding.** Activity split across a window boundary can stay under a threshold.

## Roadmap

1. Live validation on Linux and Windows servers; publish false-positive, lost-event and resource figures
2. Detection benchmark against Atomic Red Team and OTRF datasets; publish hits and misses
3. Side-by-side resource comparison with Falco, Tetragon and Sysmon + Wazuh
4. SIEM-friendly output (syslog, Elastic Common Schema)
5. Service installation (systemd unit, Windows service) and signed releases
6. Linux: resolved file paths for relative open/unlink/rename calls

See [TODOS.md](TODOS.md) for the detailed engineering backlog.

## Contributing

Issues and pull requests are welcome, especially results from running Negam on real systems (alert counts, false positives, lost events) and new test cases.

## License

MIT License — see [LICENSE](LICENSE).
