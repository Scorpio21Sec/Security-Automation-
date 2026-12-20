#!/usr/bin/env bash
set -u

required_missing=0
optional_missing=0

pass() { printf '[PASS] %s\n' "$1"; }
required() {
    printf '[MISSING: REQUIRED] %s\n' "$1"
    required_missing=1
}
optional() {
    printf '[MISSING: OPTIONAL] %s\n' "$1"
    optional_missing=1
}

printf '%s\n' 'Defensive eBPF monitor preflight (read-only)'

if [[ $(uname -s 2>/dev/null || true) == Linux ]]; then
    pass 'Linux host detected'
else
    required 'This check covers live Linux collection only; Windows and Android/Termux can analyze saved logs with the Go command.'
    printf '\n'
    exit 1
fi

if command -v go >/dev/null 2>&1; then
    go_version=$(go env GOVERSION 2>/dev/null || true)
    if [[ "$go_version" =~ ^go([0-9]+)\.([0-9]+) ]]; then
        go_major=${BASH_REMATCH[1]}
        go_minor=${BASH_REMATCH[2]}
        if (( go_major > 1 || (go_major == 1 && go_minor >= 25) )); then
            pass "Go $go_version is available"
        else
            required "Go 1.25 or newer is required for the Go monitor (found $go_version)."
        fi
    else
        required "Go 1.25 or newer is required for the Go monitor (found ${go_version:-unknown})."
    fi
else
    required 'Go 1.25 or newer is required to build the Go monitor.'
fi

if command -v auditctl >/dev/null 2>&1; then
    pass 'auditctl is installed'
    if [[ $(id -u) -eq 0 ]]; then
        if auditctl -s >/dev/null 2>&1; then
            pass 'The audit subsystem responds to auditctl'
        else
            optional 'auditctl cannot query the audit subsystem; check auditd state and kernel audit policy.'
        fi
    else
        printf '[NOTE] Run audit setup and protected-log collection with sudo.\n'
    fi
else
    optional 'auditctl is required for live audit-rule collection; the included sample logs can still be analyzed.'
fi

tracepoint_found=0
for tracepoint in \
    /sys/kernel/tracing/events/syscalls/sys_enter_bpf/id \
    /sys/kernel/debug/tracing/events/syscalls/sys_enter_bpf/id; do
    if [[ -r "$tracepoint" ]]; then
        tracepoint_found=1
        break
    fi
done
if (( tracepoint_found )); then
    pass 'syscalls/sys_enter_bpf tracepoint is present'
else
    optional 'syscalls/sys_enter_bpf tracepoint was not found; bpftrace and Go eBPF observers may be unavailable.'
fi

if command -v bpftrace >/dev/null 2>&1; then
    pass 'bpftrace is installed'
else
    optional 'Install bpftrace to use the live .bt observers.'
fi

kernel_release=$(uname -r)
kernel_major=${kernel_release%%.*}
kernel_rest=${kernel_release#*.}
kernel_minor=${kernel_rest%%.*}
if [[ "$kernel_major" =~ ^[0-9]+$ && "$kernel_minor" =~ ^[0-9]+$ ]] &&
   (( kernel_major > 5 || (kernel_major == 5 && kernel_minor >= 8) )); then
    pass "Kernel $kernel_release is new enough for ring-buffer maps"
else
    optional "Kernel $kernel_release is older than 5.8; the Go ring-buffer observer requires 5.8 or newer."
fi

if [[ -r /sys/kernel/btf/vmlinux ]]; then
    pass 'Kernel BTF is available for generating vmlinux.h'
else
    optional 'Kernel BTF is missing at /sys/kernel/btf/vmlinux; the optional CO-RE observer cannot build.'
fi

for tool in clang bpftool make; do
    if command -v "$tool" >/dev/null 2>&1; then
        pass "$tool is installed"
    else
    optional "Install $tool to build the optional Go eBPF observer."
    fi
done

if [[ -r /usr/include/bpf/bpf_helpers.h ]]; then
    pass 'eBPF helper headers are available'
else
    optional 'Install the libbpf development package (libbpf-dev or libbpf-devel) to build the kernel probe.'
fi

if [[ $(id -u) -eq 0 ]]; then
    pass 'Executing as UID 0; kernel policy or container restrictions may still block tracing'
else
    printf '[NOTE] Use sudo for installing audit rules, running bpftrace, and starting the live Go eBPF observer.\n'
fi

if (( required_missing )); then
    printf '\nRequired setup is incomplete. Follow README.md, then run this preflight again.\n'
    exit 1
fi
if (( optional_missing )); then
    printf '\nThe Go analyzer is available; optional audit, bpftrace, or live eBPF features may need setup.\n'
else
    printf '\nRequired and optional prerequisites are present.\n'
fi
exit 0
