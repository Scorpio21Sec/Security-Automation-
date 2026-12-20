# Defensive eBPF activity monitor

A read-only toolkit for recording and reviewing Linux `bpf()` syscall activity. The Go command-line analyzer reads saved Linux audit logs or JSON Lines from the optional live observer. It builds on Windows and Android/Termux for offline log analysis. Live eBPF tracepoint collection is available only on supported Linux hosts.

The live observer records syscall metadata only. It does not inspect the `bpf()` attribute pointer or loaded program contents, change kernel settings, hide activity, or send data over the network. Audit logs and evidence archives can contain sensitive host metadata; keep them access-controlled.

See [ROADMAP.md](ROADMAP.md) for the defensive scope and the original source roadmap features that are excluded.

## 1. Build the portable Go analyzer

Install Go 1.25 or newer. From this project directory, build for the machine you are using:

### Windows

```powershell
go build -o monitor.exe ./cmd/monitor
.\monitor.exe -jsonl .\examples\sample-audit.log
.\monitor.exe -jsonl .\examples\sample-libbpf.jsonl
```

The Windows build analyzes logs collected from a Linux host. It does not collect Linux kernel events from Windows.

### Android with Termux

Install Go in Termux, copy this project folder and any saved log onto the device, then run:

```sh
pkg install golang
go build -o monitor ./cmd/monitor
./monitor -jsonl ./examples/sample-audit.log
```

The Android build is for offline log analysis in a Go-enabled shell such as Termux. An ordinary Android app cannot attach this project’s Linux syscall tracepoint observer.

### Linux

```sh
go build -o monitor ./cmd/monitor
./monitor -jsonl ./examples/sample-audit.log
```

The analyzer accepts either raw audit records or the observer’s JSON Lines output and detects the format from the first non-empty line. It reads but does not modify input files. Use `-` to read standard input.

For offline baseline triage, compare a log with a known-good audit log collected from a comparable host or time window:

```sh
./monitor -jsonl -baseline ./known-good-audit.log ./audit.log
```

This flags executable/command pairs absent from the baseline. It is a small heuristic, not a verdict; an empty, stale, or nonrepresentative baseline can produce misleading results. JSON Lines output can be piped directly from the live observer on Linux:

```sh
sudo ./ebpf/bpf-activity-monitor -live -object ./ebpf/bpf_activity.bpf.o | ./monitor -jsonl -
```

## 2. Offline BPF inventory review

On an authorized Linux host, save a JSON inventory and, when needed, translated dumps for selected program IDs:

```sh
mkdir -p ./evidence/bpf-dumps
sudo bpftool -j prog show > ./evidence/bpf-programs.json
# Replace 123 with a program ID from bpf-programs.json.
sudo bpftool prog dump xlated id 123 > ./evidence/bpf-dumps/123.txt
```

Copy these files to Windows, Android/Termux, or another analysis host and run the matching command:

```powershell
.\monitor.exe inventory -programs .\evidence\bpf-programs.json -dumps .\evidence\bpf-dumps
```

```sh
./monitor inventory -programs ./evidence/bpf-programs.json -dumps ./evidence/bpf-dumps
```

The report flags empty program names and translated calls to `bpf_probe_write_user`, `bpf_override_return`, and `bpf_send_signal`. These are review indicators, not a malware verdict; legitimate programs can use powerful helpers. The analyzer reads only local files, limits input size, and never loads the dumped program. A compromised kernel can hide programs from `bpftool`; use a trusted off-host or memory-forensics source when host visibility is uncertain.

Try the included offline inventory example on Windows:

```powershell
.\monitor.exe inventory -programs .\examples\sample-bpftool-programs.json -dumps .\examples\sample-bpftool-dumps
```

## 3. Optional Linux audit collection

Live collection and the remaining steps in this section require Linux. Start with the read-only environment check:

```sh
bash preflight.sh
```

On Debian or Ubuntu, install and start auditd:

```sh
sudo apt-get update
sudo apt-get install -y auditd
sudo systemctl enable --now auditd
```

On Fedora or RHEL:

```sh
sudo dnf install -y audit
sudo systemctl enable --now auditd
```

Install the audit rules and load them:

```sh
sudo install -m 0640 audit/rules.d/ebpf-activity.rules /etc/audit/rules.d/ebpf-activity.rules
sudo augenrules --load
```

The rule uses audit syscall-name resolution and records BPF syscalls for common 64-bit and 32-bit Linux ABIs. On systems without a 32-bit ABI, auditd may reject the `b32` rule; remove that line if your audit configuration reports it as unsupported. Confirm the active rule with:

```sh
sudo auditctl -l | grep bpf_activity
```

Rules may fail to load when audit is in immutable mode. In that case, add the rules through your system's approved audit configuration process and reboot if required by local policy.

Analyze the standard audit log or the included example:

```sh
sudo ./monitor /var/log/audit/audit.log
./monitor ./examples/sample-audit.log
```

The analyzer marks program-load, program-attach, and link-create requests for review. Audit records do not show the loaded program’s helper calls or reliably expose its BPF program name. Treat these as triage signals, not proof of malware, and correlate them with process identity, package inventory, deployment records, and trusted host telemetry.

## 4. Optional live observation with bpftrace

Install bpftrace from your distribution’s package manager:

```sh
# Debian or Ubuntu
sudo apt-get install -y bpftrace

# Fedora or RHEL
sudo dnf install -y bpftrace
```

Check which tracepoints exist before running a script:

```sh
sudo bpftrace -l 'tracepoint:syscalls:sys_enter_bpf'
sudo bpftrace -l 'tracepoint:syscalls:sys_enter_execve'
sudo bpftrace -l 'tracepoint:syscalls:sys_enter_openat'
```

Run one observer at a time and stop it with Ctrl+C:

```sh
sudo bpftrace bpftrace/observe_bpf.bt
sudo bpftrace bpftrace/observe_exec.bt
sudo bpftrace bpftrace/observe_openat.bt
```

These scripts print process and syscall metadata. The open and exec observers can expose sensitive path names, so protect their output.

## 5. Optional Linux Go eBPF observer

This live observer uses Go and `github.com/cilium/ebpf` in user space. The small kernel tracepoint program remains C source because it is compiled to eBPF bytecode with Clang; there is no C++ userspace loader. The observer requires Linux kernel 5.8 or newer, kernel BTF at `/sys/kernel/btf/vmlinux`, and the `syscalls/sys_enter_bpf` tracepoint. If these are unavailable, use auditd and bpftrace instead.

Install the build dependencies:

```sh
# Debian or Ubuntu
sudo apt-get install -y clang llvm bpftool libbpf-dev make

# Fedora or RHEL
sudo dnf install -y clang llvm bpftool libbpf-devel make
```

Make sure Go 1.25 or newer is installed, then build from this project directory:

```sh
make -C ebpf
```

Start it with the required privileges and stop it with Ctrl+C:

```sh
sudo ./ebpf/bpf-activity-monitor -live -object ./ebpf/bpf_activity.bpf.o
```

It writes one JSON object per observed syscall to standard output. `timestamp_ns_since_boot` is monotonic time since boot, not wall-clock time. If the ring buffer fills, the observer reports the cumulative number of dropped events to standard error. It does not read the BPF attribute pointer or inspect loaded program contents.

To pass its JSON Lines stream to the analyzer without an intermediate file:

```sh
sudo ./ebpf/bpf-activity-monitor -live -object ./ebpf/bpf_activity.bpf.o | ./monitor -jsonl -
```

The analyzer also autodetects saved JSON Lines files. Baseline comparison is meaningful for audit logs that include executable paths; the live stream intentionally records no executable path.

## 6. Collect a local evidence snapshot

The collector records system identity, audit status and rules, visible BPF program/link/map metadata, listening sockets, and process names into a local permission-restricted archive. It does not include the audit log or send data over the network:

```sh
sudo bash collect-evidence.sh ./evidence
```

Treat the archive as sensitive incident evidence. Visibility from a potentially compromised host can be incomplete or misleading.

## 7. Remove the audit rule

Remove the installed rule and reload auditd rules:

```sh
sudo rm /etc/audit/rules.d/ebpf-activity.rules
sudo augenrules --load
```

Follow your organization's audit retention policy before removing or rotating collected logs.
