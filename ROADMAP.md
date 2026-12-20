# Defensive implementation roadmap

This implementation translates the source reference's lab roadmap into defensive, observation-only work. The supplied reference also describes backdoors, credential capture, keylogging, kernel hiding, command-and-control implants, and evasion. This project does not implement those capabilities.

| Roadmap area | Safe implementation | Files |
|---|---|---|
| eBPF/syscall fundamentals | Observe BPF syscall IDs, execve paths, and openat paths with bpftrace | `bpftrace/observe_bpf.bt`, `observe_exec.bt`, `observe_openat.bt` |
| Kernel-level BPF development and forensics | A CO-RE tracepoint observer sends BPF syscall metadata to a local ring buffer; its user-space loader is Go. The kernel probe is C, compiled to eBPF bytecode. Offline bpftool inventory triage flags empty names and selected high-risk helper calls. No program loader or hiding code | `ebpf/bpf_activity.bpf.c`, `cmd/monitor/live_linux.go`, `audit/rules.d/ebpf-activity.rules`, `internal/analyzer/analyzer.go`, `internal/inventory/inventory.go`, `collect-evidence.sh` |
| Go agent/C2 layer | Remote command and control is excluded; replaced with local evidence collection and JSON Lines triage, with no network channel | `collect-evidence.sh`, `cmd/monitor`, `internal/analyzer/analyzer.go` |
| Cross-platform log triage | The Go analyzer groups audit records, prioritizes load/attach/link-create events, flags unseen executable/command pairs against an offline baseline, and reviews saved bpftool inventories on Windows and Android/Termux | `cmd/monitor`, `internal/analyzer/analyzer.go`, `internal/inventory/inventory.go` |
| Earlier Python analyzer | Retained as an optional Linux-compatible alternative for existing scripts | `monitor.py` |
| Integration and evasion | Evasion is excluded; capture a local evidence snapshot and validate findings with trusted host telemetry and offline baseline logs | `collect-evidence.sh`, `README.md`, `internal/analyzer/analyzer.go`, `internal/inventory/inventory.go` |

## Order

1. Build `cmd/monitor` with Go 1.25 or newer on Windows, Android/Termux, or Linux to analyze saved logs.
2. On Linux, install auditd and bpftrace using your distribution packages.
3. Run `preflight.sh` and install any required Linux dependencies it reports.
4. Install and load the audit rules as described in `README.md`.
5. Run one observer at a time with elevated privileges, after checking the available tracepoint on that kernel.
6. Optionally build and run the Go userspace eBPF observer if kernel BTF and ring-buffer support are available.
7. Review audit events with the Go analyzer. Use the Python analyzer only when compatibility with existing scripts is needed.
8. Optionally collect `bpftool` JSON and translated dumps from an authorized Linux host, then review them with `monitor inventory` on any supported analysis platform.
9. If investigating a host, capture a local evidence bundle with `collect-evidence.sh` and preserve it under your incident-response process.
