#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    printf 'Usage: sudo %s [output-directory]\n' "$0" >&2
}

if [[ $# -gt 1 ]]; then
    usage
    exit 2
fi

out_dir=${1:-"$PWD/evidence"}
umask 077
mkdir -p -- "$out_dir"
out_dir=$(cd -- "$out_dir" && pwd -P)
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/ebpf-evidence.XXXXXXXX")
archive=""
complete=0
cleanup() {
    rm -rf -- "$work_dir"
    if (( complete == 0 )) && [[ -n "$archive" ]]; then
        rm -f -- "$archive"
    fi
}
trap cleanup EXIT

run_capture() {
    local name=$1
    shift
    {
        printf 'command:'
        printf ' %q' "$@"
        printf '\n'
        if command -v -- "$1" >/dev/null 2>&1; then
            if "$@"; then
                :
            else
                printf 'command exit status: %s\n' "$?"
            fi
        else
            printf 'unavailable: %s\n' "$1"
        fi
    } >"$work_dir/$name.txt" 2>&1
}

date -u +'%Y-%m-%dT%H:%M:%SZ' >"$work_dir/collection-time-utc.txt"
uname -a >"$work_dir/uname.txt" 2>&1 || true
id >"$work_dir/collector-identity.txt" 2>&1 || true
run_capture audit-status auditctl -s
run_capture audit-rules auditctl -l
run_capture bpf-programs bpftool prog show
if command -v bpftool >/dev/null 2>&1; then
    if bpftool -j prog show >"$work_dir/bpf-programs.json" 2>"$work_dir/bpf-programs-json.stderr"; then
        :
    else
        printf 'command exit status: %s\n' "$?" >>"$work_dir/bpf-programs-json.stderr"
    fi
else
    printf 'unavailable: bpftool\n' >"$work_dir/bpf-programs.json"
fi
run_capture bpf-links bpftool link show
run_capture bpf-maps bpftool map show
run_capture listening-sockets ss -lntup
run_capture processes ps -eo pid,ppid,uid,comm

archive=$(mktemp --suffix=.tar.gz "$out_dir/ebpf-evidence-XXXXXXXX")
tar -czf "$archive" -C "$work_dir" .
chmod 0600 "$archive"
complete=1
printf 'Evidence bundle created: %s\n' "$archive"
printf 'Review contents and apply your incident-response retention policy. This bundle does not include audit.log.\n'
