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

- [ ] **VM:** Ubuntu 24.04 LTS or Debian 12, x86-64, 2+ vCPUs, 4 GB RAM
- [ ] **Second machine** on the same network (another VM or your PC), needed only for the R006 tests in §6
- [ ] Packages installed:

```bash
# Ubuntu 24.04
sudo apt update
sudo apt install -y build-essential cmake ninja-build pkg-config clang llvm libbpf-dev \
                    linux-tools-common linux-tools-$(uname -r) jq curl python3 netcat-openbsd
# Debian 12: replace the two linux-tools packages with: bpftool
```

Record: distro `________`, kernel (`uname -r`) `________`, clang (`clang --version`) `________`, libbpf (`pkg-config --modversion libbpf`) `________`

---

## 1. Kernel prerequisites

| # | Command | Expected | Result |
| :-- | :--- | :--- | :--- |
| 1.1 | `uname -r` | 5.8 or newer | |
| 1.2 | `ls -l /sys/kernel/btf/vmlinux` | file exists (BTF available) | |
| 1.3 | `sudo grep -wE 'tcp_v4_connect\|tcp_v6_connect\|tcp_sendmsg\|tcp_close' /proc/kallsyms` | all four symbols listed | |
| 1.4 | `sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format` | contains `__data_loc char[] filename` | |
| 1.5 | `sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_openat/format` | args: `dfd`, `filename`, `flags`, `mode` | |
| 1.6 | `sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_renameat2/format` | args include `oldname` and `newname` (4th argument) | |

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
| 2.1 | `cmake --build build` | no errors, no warnings | |
| 2.2 | `ctest` | 100% tests passed | |
| 2.3 | `clang ... -o negam.bpf.o` | compiles. **If it fails, save the full error output: this is the first time it's compiled.** | |
| 2.4 | `llvm-objdump -h negam.bpf.o \| grep -E 'tp\|kprobe'` | sections for fork, exec, exit, openat, unlinkat, renameat2, tcp_v4_connect, tcp_v6_connect, tcp_close, tcp_sendmsg | |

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
| 3.1 | `bpftool prog loadall` | `exit=0`. **If not, keep `verifier.log`** (it has the verifier's reason) | |
| 3.2 | Start Negam (below) | no `failed to load` / `failed to attach` messages | |
| 3.3 | `sudo bpftool prog show \| grep -c handle_` (while Negam runs) | 13 programs (on arm64: 10; the legacy `unlink`/`rename`/`renameat` hooks don't exist there and negam prints a "skipped optional hook" warning) | |
| 3.4 | `sudo bpftool map show` | maps `events`, `path_scratch`, `send_agg`, `outbound_socks` | |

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
| 4.1 | `bash -c 'sleep 0.1 & wait'` | a `proc_fork` event whose `ppid` is that bash | |
| 4.2 | `python3 -c 'import os,threading; print(os.getpid()); [t.start() or t.join() for t in [threading.Thread(target=lambda:None) for _ in range(50)]]'` | **no** `proc_fork` with `ppid` = the printed PID (threads must be ignored), and only one `proc_exit` for it | |
| 4.3 | `/usr/bin/true` | `proc_exec` with `detail` `/usr/bin/true`, no `REL_PATH` (1024) | |
| 4.4 | `cp /usr/bin/true /tmp/negam-true && cd /tmp && ./negam-true; cd -` | `proc_exec` with `detail` `/tmp/negam-true` (resolved from `./negam-true`) and `TMP_PATH` (16) in `flags` | |
| 4.5 | `ln -sf /tmp/negam-true ~/negam-link && cd ~ && ./negam-link; cd -` | **Known gap:** `detail` stays `./negam-link`, no `TMP_PATH`. Record what you see. | |
| 4.6 | Any short command | one `proc_exit` per process | |

## 5. Detection rules: process and file

| # | Rule | Action | Expected | Result |
| :-- | :--- | :--- | :--- | :--- |
| 5.1 | R001 | `sudo cp /usr/bin/bash /usr/local/sbin/nginx` then `/usr/local/sbin/nginx -c 'sh -c true; true'` | `R001_WEBSHELL_SPAWN`, `exe` `sh`, `parent` `nginx` | |
| 5.2 | R001 (Python) | `/usr/local/sbin/nginx -c 'python3 -c "print(1)"; true'` | `R001`, `exe` `python3` | |
| 5.3 | R001 (fork, parent exits) | `/usr/local/sbin/nginx -c '(sleep 1; exec sh -c true) & exit'` then wait 2 s | `R001`, `exe` `sh`. `parent` should show `nginx` (fork-time parent kept after reparenting to PID 1). | |
| 5.4 | R002 | `cp /usr/bin/curl /tmp/negam-curl && /tmp/negam-curl -s -m 2 http://192.0.2.1/` | `R002_TMP_EXEC_NET`, `exe` `negam-curl` | |
| 5.5 | R002 (daemonized) | `(setsid /tmp/negam-curl -s -m 2 http://192.0.2.1/ >/dev/null 2>&1 &)` | `R002` | |
| 5.6 | R002 (deep path) | `D=/tmp/$(printf 'a%.0s' {1..90}); mkdir -p $D && cp /usr/bin/curl $D/c && $D/c -s -m 2 http://192.0.2.1/` | `R002` even though `detail` no longer shows `/tmp/` | |
| 5.7 | R003 | `echo '# negam test' \| sudo tee /etc/cron.d/negam-test >/dev/null` | `R003_PERSISTENCE`, `exe` `tee` | |
| 5.8 | R003 (relative path) | `cd /etc/cron.d && echo '#' \| sudo tee negam-rel >/dev/null; cd -` | **Known gap:** probably no alert. Record it. | |
| 5.9 | R004 | `sudo touch /etc/shadow` | `R004_CRED_ACCESS` | |
| 5.10 | R005 (`mv`, renameat2) | `mkdir -p ~/r5a ~/r5a-dst && cd ~/r5a && for i in $(seq 30); do echo x > f$i; done; sleep 11; mv ~/r5a/f* ~/r5a-dst/; cd -` | `R005_RANSOMWARE`, `exe` `mv` | |
| 5.11 | R005 (Python, legacy `rename`) | `mkdir -p ~/r5b && cd ~/r5b && for i in $(seq 30); do echo x > f$i; done; sleep 11; python3 -c "import os; [os.rename(f'f{i}', f'f{i}.locked') for i in range(1,31)]"; cd -` | 30 `file_rename` events (legacy `rename` syscall, now hooked) and `R005_RANSOMWARE`, `exe` `python3` | |
| 5.12 | Deletes (legacy `unlink`) | `python3 -c "import os; [os.remove(f'$HOME/r5b/f{i}.locked') for i in range(1,31)]"` | 30 `file_delete` events (legacy `unlink` syscall, now hooked). Compare: `rm ~/r5a-dst/*` should show 30 `file_delete` events. | |

**Note on 5.3:** the forked child keeps nginx's taint. After nginx exits the child is reparented to PID 1; Negam keeps the fork-time parent name only when the new parent is PID 1. On hosts with a subreaper (`systemd --user`, container init, `tini`) the new parent isn't PID 1, so `parent` may still show the subreaper. Record what you see.

The 11-second `sleep` lets the counting window expire between creating the files and renaming them, so the alert comes from the renames, not the file creation.

## 6. Detection rules: network

`192.0.2.1` and `2001:db8::1` are reserved documentation addresses: connection attempts go nowhere but still pass through the kernel's connect path.

| # | Check | Action | Expected | Result |
| :-- | :--- | :--- | :--- | :--- |
| 6.1 | R007 | `python3 -c "import socket; socket.setdefaulttimeout(0.05); [socket.socket().connect_ex(('192.0.2.1',p)) for p in range(1,41)]"` | `R007_NET_SCAN`, `exe` `python3` | |
| 6.2 | IPv6 | `python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(1); print(s.connect_ex(('2001:db8::1',443)))"` | `net_connect` with `flags` 5 (`OUTBOUND` + `IPV6`), `dst_ip` 2001:0db8:… | |
| 6.3 | Dual-stack | `python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.settimeout(1); s.connect_ex(('::ffff:192.0.2.1',443))"` | exactly **one** `net_connect` for that PID, `flags` 4, `dst_ip` 192.0.2.1 (not two) | |
| 6.4 | Loopback | `python3 -c "import socket; s=socket.socket(); s.settimeout(0.2); s.connect_ex(('127.0.0.1',9))"` | **no** `net_connect` for that PID | |
| 6.5 | R008 | `python3 -c "import socket,time; socket.setdefaulttimeout(0.3); [(socket.socket().connect_ex(('192.0.2.1',443)), time.sleep(1.7)) for i in range(10)]"` (about 20 s) | `R008_C2_BEACON` | |
| 6.6 | R006 positive | On the **second machine**: `nc -l 9000 > /dev/null`. On the VM: `head -c 20M /dev/urandom \| nc -q1 <second-machine-ip> 9000` | `R006_EXFIL_SPIKE`, `exe` `nc` | |
| 6.7 | R006 negative (server) | On the VM: `mkdir -p ~/www && head -c 30M /dev/urandom > ~/www/big.bin && cd ~/www && python3 -m http.server 8080`. On the second machine: `curl -o /dev/null http://<vm-ip>:8080/big.bin` | **no** R006 for `python3` (server responses aren't outbound connections) | |
| 6.8 | R006 negative (loopback) | On the VM, with 6.7's server running: `curl -o /dev/null http://127.0.0.1:8080/big.bin` | **no** R006, no `net_connect` | |

## 7. Shutdown counters

Stop Negam with Ctrl+C (or wait for `--duration`), then:

```bash
cat /tmp/negam.stderr
jq -r 'select(.kind=="alert") | .rule' /tmp/negam.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.kind=="alert") | "\(.rule) \(.exe)"' /tmp/negam.jsonl | sort | uniq -c | sort -rn | head -20
```

| # | Check | Expected | Result |
| :-- | :--- | :--- | :--- |
| 7.1 | `dropped=` in the summary line | 0 | |
| 7.2 | Alerts not caused by the tests above (second command) | list them all, they're potential false positives | |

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
| 9.1 | RSS over time | flat (about 16 MiB plus libbpf), no growth | |
| 9.2 | CPU | record average and peak `%CPU` | |
| 9.3 | Alerts per day | record per rule, with the top `exe` names | |
| 9.4 | `dropped=` at the end | 0, or record the number | |

---

## What to send back

1. The filled-in result columns (any ✗ with a one-line note)
2. `verifier.log` and the clang output, if §2–3 failed
3. `/tmp/negam.stderr`
4. The alert summaries from §7
5. For anything unexpected: the matching raw lines, e.g. `jq -c 'select(.pid==<pid>)' /tmp/negam.jsonl`
