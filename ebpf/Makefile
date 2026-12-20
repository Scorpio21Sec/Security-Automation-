CLANG ?= clang
BPFTOOL ?= bpftool
GO ?= go
BPF_TARGET ?= $(shell case "$$(uname -m)" in s390x|ppc64|mips|mips64) echo bpfeb ;; *) echo bpfel ;; esac)

BPF_CFLAGS ?= -O2 -g -target $(BPF_TARGET)

.PHONY: all clean check-deps

all: check-deps bpf-activity-monitor

check-deps:
	@command -v "$(CLANG)" >/dev/null || { echo "missing clang" >&2; exit 1; }
	@command -v "$(BPFTOOL)" >/dev/null || { echo "missing bpftool" >&2; exit 1; }
	@command -v "$(GO)" >/dev/null || { echo "missing Go (1.25 or newer)" >&2; exit 1; }
	@command -v uname >/dev/null || { echo "missing uname" >&2; exit 1; }
	@test -r /sys/kernel/btf/vmlinux || { echo "kernel BTF unavailable at /sys/kernel/btf/vmlinux" >&2; exit 1; }

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

bpf_activity.bpf.o: bpf_activity.bpf.c vmlinux.h
	$(CLANG) $(BPF_CFLAGS) -I. -I/usr/include -c $< -o $@

bpf-activity-monitor: bpf_activity.bpf.o ../cmd/monitor/*.go ../internal/analyzer/*.go ../internal/inventory/*.go ../go.mod
	cd .. && $(GO) build -o ebpf/bpf-activity-monitor ./cmd/monitor

clean:
	rm -f vmlinux.h vmlinux.h.tmp bpf_activity.bpf.o bpf-activity-monitor
