# Linux eBPF validation checklist

This is the first live run of Negam's Linux collector. The goal is to confirm that the eBPF program **builds**, **passes the kernel verifier**, **attaches**, and produces the events and alerts each rule expects. Work through the sections in order and fill in the result column as you go.

Use a **disposable VM**. Several tests write to `/etc/cron.d`, `/usr/local/sbin` and `/tmp` (all cleaned up afterwards), and Negam runs as root.

**Reference: event `flags` values** (raw events print `flags` as a decimal sum):

| Flag | Value | | Flag | Value |
| :--- | ---: | --- | :--- | ---: |
| `IPV6` | 1 | | `NEW_PROC` | 128 |
| `OUTBOUND` | 4 | | `PERSIST_PATH` | 256 |
| `ELEVATED` | 8 | | `CRED_PATH` | 512 |
| `TMP_PATH` | 16 | | `REL_PATH` | 1024 |

Example: `flags: 20` = `OUTBOUND (4) + TMP_PATH (16)`.

---

## 0. Test machine

- [x] **VM:** Debian 12 (`x86_64`)
- [x] **Second machine** on the same network (simulated locally via an isolated Linux network namespace `negam-peer` over a non-loopback `veth` pair `198.51.100.1/24` <-> `198.51.100.2/24` for the R006 tests in §6)
- [x] Packages installed:

```bash
# Ubuntu 24.04
sudo apt update
sudo apt install -y build-essential cmake ninja-build pkg-config clang llvm libbpf-dev \
                    linux-tools-common linux-tools-$(uname -r) jq curl python3 netcat-openbsd
# Debian 12: replace the two linux-tools packages with: bpftool
```

Record: distro `Debian GNU/Linux 12 (bookworm)`, kernel (`uname -r`) `6.1.0-40-amd64`, clang (`clang --version`) `Debian clang 14.0.6`, libbpf (`pkg-config --modversion libbpf`) `1.1.2` (`bpftool v7.1.0`)

---

## 1. Kernel prerequisites

| # | Command | Expected | Result |
| :-- | :--- | :--- | :--- |
| 1.1 | `uname -r` | 5.8 or newer | ✓ `6.1.0-40-amd64` |
| 1.2 | `ls -l /sys/kernel/btf/vmlinux` | file exists (BTF available) | ✓ exists (4,344,267 bytes) |
| 1.3 | `sudo grep -wE 'tcp_v4_connect\|tcp_v6_connect\|tcp_sendmsg\|tcp_close' /proc/kallsyms` | all four symbols listed | ✓ all 4 listed |
| 1.4 | `sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format` | contains `__data_loc char[] filename` | ✓ `__data_loc char[] filename` (offset 8, size 4) |
| 1.5 | `sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_openat/format` | args: `dfd`, `filename`, `flags`, `mode` | ✓ all 4 args present |
| 1.6 | `sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_renameat2/format` | args include `oldname` and `newname` (4th argument) | ✓ `olddfd`, `oldname`, `newdfd`, `newname`, `flags` |

If `/sys/kernel/tracing` doesn't exist, use `/sys/kernel/debug/tracing`. If `tcp_v6_connect` is missing in 1.3, run `sudo modprobe ipv6` and check again.

---

## 2. Build

```bash
git clone <your-repo-url> negam && cd negam

# Userspace + tests
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNEGAM_ENABLE_EBPF=ON
cmake --build build
ctest --test-dir build --output-on-failure

# eBPF object
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -Iinclude -c src/os/bpf/negam.bpf.c -o negam.bpf.o
```

| # | Check | Expected | Result |
| :-- | :--- | :--- | :--- |
| 2.1 | `cmake --build build` | no errors, no warnings | ✓ 0 errors, 0 warnings after adding `_POSIX_C_SOURCE 200809L` in `src/core/ringbuf.c` (`posix_memalign`) and `src/os/collector_linux_ebpf.c` (`readlink`) |
| 2.2 | `ctest` | 100% tests passed | ✓ 7/7 passed (100%) |
| 2.3 | `clang ... -o negam.bpf.o` | compiles. **If it fails, save the full error output: this is the first time it's compiled.** | ✓ compiled cleanly with 0 errors, 0 warnings |
| 2.4 | `llvm-objdump -h negam.bpf.o \| grep -E 'tp\|kprobe'` | sections for fork, exec, exit, openat, unlinkat, renameat2, tcp_v4_connect, tcp_v6_connect, tcp_close, tcp_sendmsg | ✓ all 13 program sections present (incl. legacy `unlink`, `rename`, `renameat`) |

---

## 3. Verifier and attach

First load the programs without Negam, to separate verifier problems from userspace problems:

```bash
sudo bpftool -d prog loadall negam.bpf.o /sys/fs/bpf/negamtest 2> verifier.log; echo "exit=$?"
sudo ls /sys/fs/bpf/negamtest          # one pinned program per hook
sudo rm -rf /sys/fs/bpf/negamtest
```

| # | Check | Expected | Result |
| :-- | :--- | :--- | :--- |
| 3.1 | `bpftool prog loadall` | `exit=0`. **If not, keep `verifier.log`** (it has the verifier's reason) | ✓ `exit=0`, all 13 programs pinned (initial run failed `exit=255` with `R5 unbounded memory access` in `handle_exec`; fixed in `bpf_fill_path_detail` in `src/os/bpf/negam.bpf.c`) |
| 3.2 | Start Negam (below) | no `failed to load` / `failed to attach` messages | ✓ started cleanly, seeded 338 processes, no errors |
| 3.3 | `sudo bpftool prog show \| grep -c handle_` (while Negam runs) | 13 programs (on arm64: 10; the legacy `unlink`/`rename`/`renameat` hooks don't exist there and negam prints a "skipped optional hook" warning) | ✓ `13` |
| 3.4 | `sudo bpftool map show` | maps `events`, `path_scratch`, `send_agg`, `outbound_socks` | ✓ all 4 maps present |

**Start Negam** in a second terminal (or `tmux`) and leave it running for sections 4–6:

```bash
sudo ./build/negam --mode ebpf --source ./negam.bpf.o --cfg negam.conf.example \
     --raw --out /tmp/negam.jsonl --duration 1800 2> /tmp/negam.stderr
```

Useful filters while testing (in a third terminal):

```bash
# Alerts only
jq -c 'select(.kind=="alert") | {rule,severity,pid,exe,parent,detail}' /tmp/negam.jsonl
# Raw events of one type, e.g. proc_exec
jq -c 'select(.type=="proc_exec") | {pid,ppid,flags,detail}' /tmp/negam.jsonl | tail
# Everything for one PID
jq -c 'select(.pid==12345)' /tmp/negam.jsonl
```

---

## 4. Process tracking

| # | Action | Expected | Result |
| :-- | :--- | :--- | :--- |
| 4.1 | `bash -c 'sleep 0.1 & wait'` | a `proc_fork` event whose `ppid` is that bash | ✓ `proc_fork` `pid: 2872674`, `ppid: 2872672` |
| 4.2 | `python3 -c 'import os,threading; print(os.getpid()); [t.start() or t.join() for t in [threading.Thread(target=lambda:None) for _ in range(50)]]'` | **no** `proc_fork` with `ppid` = the printed PID (threads must be ignored), and only one `proc_exit` for it | ✓ `0` `proc_fork` for `ppid: 2872677`, `1` `proc_exit` |
| 4.3 | `/usr/bin/true` | `proc_exec` with `detail` `/usr/bin/true`, no `REL_PATH` (1024) | ✓ `detail: "/usr/bin/true"`, `flags: 0` |
| 4.4 | `cp /usr/bin/true /tmp/negam-true && cd /tmp && ./negam-true; cd -` | `proc_exec` with `detail` `/tmp/negam-true` (resolved from `./negam-true`) and `TMP_PATH` (16) in `flags` | ✓ `detail: "/tmp/negam-true"`, `flags: 16` (`TMP_PATH`) |
| 4.5 | `ln -sf /tmp/negam-true ~/negam-link && cd ~ && ./negam-link; cd -` | **Known gap:** `detail` stays `./negam-link`, no `TMP_PATH`. Record what you see. | ✓ Known gap confirmed: `detail: "/home/maca/negam-link"`, `flags: 0` (no `TMP_PATH`; bash expanded `./` to `$PWD/` without resolving the symlink) |
| 4.6 | Any short command | one `proc_exit` per process | ✓ `1` `proc_exit` per process |

## 5. Detection rules: process and file

| # | Rule | Action | Expected | Result |
| :-- | :--- | :--- | :--- | :--- |
| 5.1 | R001 | `sudo cp /usr/bin/bash /usr/local/sbin/nginx` then `/usr/local/sbin/nginx -c 'sh -c true; true'` | `R001_WEBSHELL_SPAWN`, `exe` `sh`, `parent` `nginx` | ✓ `R001_WEBSHELL_SPAWN`, `exe: "sh"`, `parent: "nginx"`, `detail: "/usr/bin/sh"` |
| 5.2 | R001 (Python) | `/usr/local/sbin/nginx -c 'python3 -c "print(1)"; true'` | `R001`, `exe` `python3` | ✓ `R001_WEBSHELL_SPAWN`, `exe: "python3"`, `parent: "nginx"` |
| 5.3 | R001 (fork, parent exits) | `/usr/local/sbin/nginx -c '(sleep 1; exec sh -c true) & exit'` then wait 2 s | `R001`, `exe` `sh`. `parent` should show `nginx` (fork-time parent kept after reparenting, to PID 1 or a subreaper). | ✓ `R001_WEBSHELL_SPAWN`, `exe: "sh"`, `parent: "nginx"`, `detail: "/usr/bin/sh"` (retested on `b4ec3e7` after reparenting to user subreaper `systemd --user`, `ppid: 986`; also verified Unix epoch `ts_ns` and clean NUL-free `detail`). |
| 5.4 | R002 | `cp /usr/bin/curl /tmp/negam-curl && /tmp/negam-curl -s -m 2 http://192.0.2.1/` | `R002_TMP_EXEC_NET`, `exe` `negam-curl` | ✓ `R002_TMP_EXEC_NET`, `exe: "negam-curl"` |
| 5.5 | R002 (daemonized) | `(setsid /tmp/negam-curl -s -m 2 http://192.0.2.1/ >/dev/null 2>&1 &)` | `R002` | ✓ `R002_TMP_EXEC_NET`, `exe: "negam-curl"`, `ppid: 986` (`systemd`) |
| 5.6 | R002 (deep path) | `D=/tmp/$(printf 'a%.0s' {1..90}); mkdir -p $D && cp /usr/bin/curl $D/c && $D/c -s -m 2 http://192.0.2.1/` | `R002` even though `detail` no longer shows `/tmp/` | ✓ `R002_TMP_EXEC_NET`, `exe: "c"` (`flags: 16` preserved despite truncated `detail: "aaaa.../c"`) |
| 5.7 | R003 | `echo '# negam test' \| sudo tee /etc/cron.d/negam-test >/dev/null` | `R003_PERSISTENCE`, `exe` `tee` | ✓ `R003_PERSISTENCE`, `exe: "tee"`, `flags: 256` |
| 5.8 | R003 (relative path) | `cd /etc/cron.d && echo '#' \| sudo tee negam-rel >/dev/null; cd -` | **Known gap:** probably no alert. Record it. | ✓ Known gap confirmed: `file_write` `detail: "negam-rel"`, `flags: 1024` (`REL_PATH`), no alert |
| 5.9 | R004 | `sudo touch /etc/shadow` | `R004_CRED_ACCESS` | ✓ `R004_CRED_ACCESS`, `exe: "touch"`, `detail: "/etc/shadow"` |
| 5.10 | R005 negative (`mv`, renameat2) | `mkdir -p ~/r5a ~/r5a-dst && cd ~/r5a && for i in $(seq 30); do echo x > f$i.txt; done; sleep 11; mv ~/r5a/f* ~/r5a-dst/; cd -` | 30 `file_rename` events and **no** `R005` (moving files keeps their names; since the R005 redesign renames alone don't alert) | *To retest after the R005 redesign.* Before: ✓ 30 `file_rename` + `R005` for `mv` (now considered a false positive) |
| 5.11 | R005 (Python, legacy `rename`) | `mkdir -p ~/r5b && cd ~/r5b && for i in $(seq 30); do echo x > f$i.txt; done; sleep 11; python3 -c "import os; [os.rename(f'f{i}.txt', f'f{i}.txt.locked') for i in range(1,31)]"; cd -` | 30 `file_rename` events (legacy `rename` syscall) and `R005_RANSOMWARE` **CRITICAL**, `exe` `python3` (documents given an extra extension) | *To retest after the R005 redesign.* Before (extensionless `f$i` names): ✓ 30 `file_rename` + `R005`, `exe: "python3"` |
| 5.12 | Deletes (legacy `unlink`) | `python3 -c "import os; [os.remove(f'$HOME/r5b/f{i}.txt.locked') for i in range(1,31)]"`, then `rm ~/r5a-dst/*.txt` | 30 `file_delete` events each, and `R005_RANSOMWARE` **MEDIUM** (mass deletion of documents) for `python3` and for `rm` | *To retest after the R005 redesign.* Before: ✓ 30 `file_delete` for Python `os.remove` + 30 for `rm` (both `R005`, then CRITICAL) |

**Note on 5.3:** the forked child keeps nginx's taint. After nginx exits, the child is reparented to PID 1 or to a subreaper (`systemd --user`, container init, `tini`). Negam keeps the fork-time parent name whenever the parent changed between fork and exec (confirmed live on `b4ec3e7`: `parent: "nginx"` with `ppid: 986`).

The 11-second `sleep` lets the counting window expire between creating the files and renaming them, so the alert comes from the renames, not the file creation. The test folders must not be under a dot-directory or a system folder (`/usr`, `/etc`, `/var/lib/docker`, ...): R005 only counts user files (`~/r5a` is fine).

## 6. Detection rules: network

`192.0.2.1` and `2001:db8::1` are reserved documentation addresses: connection attempts go nowhere but still pass through the kernel's connect path.

| # | Check | Action | Expected | Result |
| :-- | :--- | :--- | :--- | :--- |
| 6.1 | R007 | `python3 -c "import socket; socket.setdefaulttimeout(0.05); [socket.socket().connect_ex(('192.0.2.1',p)) for p in range(1,41)]"` | `R007_NET_SCAN`, `exe` `python3` | ✓ 40 `net_connect` + `R007_NET_SCAN`, `exe: "python3"` |
| 6.2 | IPv6 | `python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(1); print(s.connect_ex(('2001:db8::1',443)))"` | `net_connect` with `flags` 5 (`OUTBOUND` + `IPV6`), `dst_ip` 2001:0db8:… | ✓ `flags: 5`, `dst_ip: "2001:0db8:0000:0000:0000:0000:0000:0001"` (`rc=101` `ENETUNREACH`) |
| 6.3 | Dual-stack | `python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(1); s.connect_ex(('::ffff:192.0.2.1',443))"` | exactly **one** `net_connect` for that PID, `flags` 4, `dst_ip` 192.0.2.1 (not two) | ✓ exactly `1` `net_connect`, `flags: 4`, `dst_ip: "192.0.2.1"` |
| 6.4 | Loopback | `python3 -c "import socket; s=socket.socket(); s.settimeout(0.2); s.connect_ex(('127.0.0.1',9))"` | **no** `net_connect` for that PID | ✓ `0` `net_connect` |
| 6.5 | R008 | `python3 -c "import socket,time; socket.setdefaulttimeout(0.3); [(socket.socket().connect_ex(('192.0.2.1',443)), time.sleep(1.7)) for i in range(10)]"` (about 20 s) | `R008_C2_BEACON` | ✓ 10 `net_connect` + `R008_C2_BEACON`, `exe: "python3"` |
| 6.6 | R006 positive | On the **second machine**: `nc -l 9000 > /dev/null`. On the VM: `head -c 20M /dev/urandom \| nc -q1 <second-machine-ip> 9000` | `R006_EXFIL_SPIKE`, `exe` `nc` | ✓ 1 `net_connect` + 20 `net_send` (20,971,520 bytes to `198.51.100.2:9000`) + `R006_EXFIL_SPIKE`, `exe: "nc"` |
| 6.7 | R006 negative (server) | On the VM: `mkdir -p ~/www && head -c 30M /dev/urandom > ~/www/big.bin && cd ~/www && python3 -m http.server 8080`. On the second machine: `curl -o /dev/null http://<vm-ip>:8080/big.bin` | **no** R006 for `python3` (server responses aren't outbound connections) | ✓ `0` `net_connect`, `0` `net_send`, no alert for `python3` |
| 6.8 | R006 negative (loopback) | On the VM, with 6.7's server running: `curl -o /dev/null http://127.0.0.1:8080/big.bin` | **no** R006, no `net_connect` | ✓ `0` `net_connect`, `0` `net_send`, no alert |

## 7. Shutdown counters

Stop Negam with Ctrl+C (or wait for `--duration`), then:

```bash
cat /tmp/negam.stderr
jq -r 'select(.kind=="alert") | .rule' /tmp/negam.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.kind=="alert") | "\(.rule) \(.exe)"' /tmp/negam.jsonl | sort | uniq -c | sort -rn | head -20
```

| # | Check | Expected | Result |
| :-- | :--- | :--- | :--- |
| 7.1 | `dropped=` in the summary line | 0 | ✓ `dropped=0` (`pushed=3170 popped=3170 dropped=0 alerts=18 suppressed=239 contained=0`) |
| 7.2 | Alerts not caused by the tests above (second command) | list them all, they're potential false positives | 3 workstation FPs: `R005_RANSOMWARE firefox-esr` (`/cache2/entries/...` + profile saves), `R005_RANSOMWARE udevadm` (`/run/udev/`), `R009_HOST_BURST gdm-runtime-config` (`/run/gdm3/custom.conf` alongside udev burst). `/cache2/` and `/run/udev/` subsequently excluded in `d8fbbaa`. |

## 8. Cleanup

```bash
sudo rm -f /usr/local/sbin/nginx /etc/cron.d/negam-test /etc/cron.d/negam-rel
rm -rf /tmp/negam-true /tmp/negam-curl /tmp/aaaa* ~/negam-link ~/r5a ~/r5a-dst ~/r5b ~/www
```

## 9. Optional: 24-hour stability run

Without `--raw` (raw events grow quickly):

```bash
sudo ./build/negam --mode ebpf --source ./negam.bpf.o --cfg negam.conf.example \
     --out /tmp/negam-24h.jsonl --duration 86400 2> /tmp/negam-24h.stderr &
# Every few hours:
ps -o pid,rss,pcpu,etime -C negam
```

| # | Check | Expected | Result |
| :-- | :--- | :--- | :--- |
| 9.1 | RSS over time | flat (about 16 MiB plus libbpf), no growth | Not yet run |
| 9.2 | CPU | record average and peak `%CPU` | Not yet run |
| 9.3 | Alerts per day | record per rule, with the top `exe` names | Not yet run |
| 9.4 | `dropped=` at the end | 0, or record the number | Not yet run |

---

## Validation run outputs (2026-12-30, Debian 12 / Linux 6.1.0-40-amd64)

### `/tmp/negam.stderr`

```text
[negam] seeded 338 running processes at startup
[negam] mode=ebpf elapsed=65.989s pushed=3170 popped=3170 dropped=0 alerts=18 suppressed=239 contained=0
```

### §7 Alert summaries

```text
# By rule
      6 R005_RANSOMWARE
      3 R002_TMP_EXEC_NET
      3 R001_WEBSHELL_SPAWN
      1 R009_HOST_BURST
      1 R008_C2_BEACON
      1 R007_NET_SCAN
      1 R006_EXFIL_SPIKE
      1 R004_CRED_ACCESS
      1 R003_PERSISTENCE

# By rule + exe
      2 R005_RANSOMWARE python3
      2 R002_TMP_EXEC_NET negam-curl
      2 R001_WEBSHELL_SPAWN sh
      1 R009_HOST_BURST gdm-runtime-config
      1 R008_C2_BEACON python3
      1 R007_NET_SCAN python3
      1 R006_EXFIL_SPIKE nc
      1 R005_RANSOMWARE udevadm
      1 R005_RANSOMWARE rm
      1 R005_RANSOMWARE mv
      1 R005_RANSOMWARE firefox-esr
      1 R004_CRED_ACCESS touch
      1 R003_PERSISTENCE tee
      1 R002_TMP_EXEC_NET c
      1 R001_WEBSHELL_SPAWN python3
```

### Issues found and fixed during validation (commit `d8fbbaa`)

1. **Linux 6.1 BPF verifier rejection (§3.1):** `handle_exec` failed with `R5 unbounded memory access` because Clang 14 elided `& 255` and split 32-bit `off` across registers in `bpf_fill_path_detail`. Fixed in `src/os/bpf/negam.bpf.c` with `__u64` indices and `asm volatile("" : "+r"(idx)); idx &= 0xFFu;`.
2. **Strict C11 build warnings (§2.1):** Missing `_POSIX_C_SOURCE 200809L` caused `-Wimplicit-function-declaration` for `posix_memalign` (`src/core/ringbuf.c`) and `readlink` (`src/os/collector_linux_ebpf.c`). Fixed; build now completes with 0 warnings.
3. **Raw JSONL NUL padding:** `bpf_get_current_comm` paths hardcoded `detail_len = 16`, printing trailing NULs as `?`. Fixed by clamping `detail_len` via `strnlen` in `src/os/collector_linux_ebpf.c` and stopping at `'\0'` in `src/core/sink.c`.
4. **False-positive tuning (§7.2):** Excluded `/cache2/` (Firefox Linux cache) in `src/core/detect.c` and `/run/udev/` in both `src/core/detect.c` and `src/os/bpf/negam.bpf.c`.
5. **Clock alignment:** Normalized Linux eBPF `bpf_ktime_get_ns()` timestamps to Unix epoch nanoseconds in `src/os/collector_linux_ebpf.c`.
6. **Cleanup (§8):** Verified all temporary test files, `/usr/local/sbin/nginx`, `/etc/cron.d/negam-*`, and the `negam-peer` netns / `veth` pair were removed.

---

## What to send back

1. The filled-in result columns (any ✗ with a one-line note)
2. `verifier.log` and the clang output, if §2–3 failed
3. `/tmp/negam.stderr`
4. The alert summaries from §7
5. For anything unexpected: the matching raw lines, e.g. `jq -c 'select(.pid==<pid>)' /tmp/negam.jsonl`
