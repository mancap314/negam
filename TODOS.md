# Negam — Production Readiness & Roadmap (`TODOS.md`)

> **Positioning:** *Smallest footprint (~15.8 MiB RAM, <1% CPU), fully auditable pure C11, zero cloud telemetry, runs where heavier EDRs (Wazuh/Defender/CrowdStrike) can't.*
> **Current Status:** Core C11 telemetry spine, Windows ETW (with `FileObject`/`KeyObject` caches) & Linux eBPF CO-RE collectors, 12 behavioral/streaming rules (`R001`–`R012`), startup process snapshots, config/allowlist loader, and `negam_bench` (**7/7 CTest passing**, **22/30 = 73.3% on-target Recall** on real OTRF datasets, **>5–7M events/sec** core throughput).

---

## 1. High-Leverage Code Upgrades (Next Up)
- [ ] **Offline Sigma-to-C Rule Compiler (`tools/sigma2c.py`)**
  - [ ] Compile standard Sigma YAML rules (`process_creation`, `file_event`, `registry_event`, `network_connection`) into a static C table (`include/negam/sigma_rules.h`) at build time
  - [ ] Preserve zero runtime YAML/regex overhead, zero hot-path allocations, and full C auditability
  - [ ] Ship a curated starter pack of high-signal Sigma rules (50–200+ rules) alongside `R001`–`R012`
- [ ] **SIEM-Ready Output Formats & Transport**
  - [ ] Add `--format <jsonl|ecs|cef>` to `sink.c` (Elastic Common Schema + ArcSight/QRadar CEF)
  - [ ] Add `--syslog <host:port>` (RFC 5424 UDP/TCP) for direct drop-in with Wazuh, Graylog, Elastic, Splunk
  - [ ] Add size/day-based log rotation for local JSONL output files
- [ ] **OS Service Packaging & Dead-Man's-Switch Heartbeat**
  - [ ] Windows Service mode (`--install` / `--uninstall` via SCM `StartServiceCtrlDispatcherA`)
  - [ ] Hardened Linux `systemd` unit (`deploy/negam.service` with `CAP_BPF`, `CAP_PERFMON`, `NoNewPrivileges=yes`)
  - [ ] Periodic `"kind":"heartbeat"` emission (every 60s: uptime, `pushed`, `dropped`, `etw_misses`) so SIEMs alert immediately if `negam` is killed or blinded

---

## 2. Live OS Validation, Performance & False-Positive Tuning
- [ ] **Windows ETW Optimization & Live 24h+ Validation**
  - [ ] Cache TDH field offsets once per `(provider, event_id, version)` via `TdhGetEventInformation` and read `UserData` directly (remove per-event `TdhGetProperty` schema lookups)
  - [ ] Check ETW session `EventsLost` counter and report drops alongside ringbuf drops
  - [ ] Run a 24h+ live ETW session on Windows 11 & Windows Server; measure real-world **FPR (alerts / host-day)** and curate default `allow_exe` entries
  - [ ] Correlate live Windows `ProcessAccess` (`GrantedAccess & 0x0010` `PROCESS_VM_READ`) for LSASS
- [ ] **Linux eBPF Live Kernel Validation & Expansion**
  - [x] Validate `negam --mode ebpf` live on a real Linux 5.8+ kernel (validated on Debian 12 / Linux 6.1: all 13 hooks verified & attached, 255-step hash loop, `tp_btf/sched_process_fork` thread filter, `::ffff:a.b.c.d` dual-stack dedup, outbound-only `tcp_sendmsg`, `R001`–`R009` passing with `dropped=0`)
  - [ ] Resolve full paths (`d_path` / `bpf_d_path` or parent traversal) and capture `argv` in `handle_exec` so `R002` and `R012` work reliably on Linux
  - [ ] Hook `tcp_sendmsg` / `udp_sendmsg`, `tcp_v6_connect`, and legacy `rename`/`unlink` syscalls
  - [x] Normalize Linux eBPF timestamps to Unix epoch so Windows and Linux alerts align in SIEMs
- [ ] **Reproducible Public Benchmarks (`BENCHMARKS.md`)**
  - [ ] Script reproducing `negam_bench`, the 30-dataset OTRF suite, and a 24h benign baseline with transparent Recall, Precision, FPR, CPU%, and RAM numbers

---

## 3. Hardening, Tamper Resistance & Swiss Administration Readiness
- [ ] **Tamper Resistance & Signing**
  - [ ] Linux: eBPF LSM self-protection hook (`task_kill` / `ptrace_access_check`) preventing unauthorized termination of Negam's PID
  - [ ] Windows: Restricted service DACL (block non-SYSTEM stop/delete) + Authenticode binary signing
  - [ ] Harden allowlisting: support **SHA-256 / full-path allowlists** instead of basename-only `allow_exe`
- [ ] **Detection Core Refinements**
  - [ ] Replace fixed tumbling windows with true sliding sub-bucket windows (e.g., 10 × 1s buckets) to close window-boundary evasion
  - [ ] Either repurpose the 16 KiB Count-Min Sketch for per-directory / per-destination heavy hitters or replace the single-key `R009` counter with a `uint32_t`
  - [ ] Add optional process-tree suspension and firewall IP-block hooks (Windows Firewall / `nftables`) for `--contain`
  - [ ] Optional Phase 4: compiled fixed-point Decision Tree / Half-Space Tree trained on real host telemetry
- [ ] **Swiss Operator Documentation & Pilot Materials**
  - [ ] Concise operator & deployment guides in **German (`docs/de/`)** and **French (`docs/fr/`)** (Italian bonus)
  - [ ] Explicit **NCSC / BACS 24-hour incident triage & export guide**
