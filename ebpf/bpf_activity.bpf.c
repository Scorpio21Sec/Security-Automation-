// Read-only syscall observer: publish bpf() command metadata to a local ring
// buffer. This program does not inspect the bpf() attribute pointer or modify
// kernel/user memory.

// vmlinux.h is generated for the target kernel.  Guard the fallback so editors
// can also parse this file when the generated header has not been installed
// in the workspace/include path.
#if __has_include("vmlinux.h")
#include "vmlinux.h"
#else
#if __has_include(<linux/types.h>)
#include <linux/types.h>
#elif __has_include(<stdint.h>)
#include <stdint.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
#else
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

struct trace_event_raw_sys_enter {
    __u64 args[6];
};
#endif

#if __has_include(<bpf/bpf_core_read.h>)
#include <bpf/bpf_core_read.h>
#else
/* Keep editor-only builds useful when libbpf headers are not on the include path. */
#define BPF_CORE_READ(src, field) ((src)->field)
#endif

#if __has_include(<bpf/bpf_helpers.h>)
#include <bpf/bpf_helpers.h>
#else
#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

struct bpf_activity_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u32 command;
    __u32 reserved;
    char comm[16];
};

struct events_map {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
};
struct events_map events SEC(".maps");

struct dropped_events_map {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
};
struct dropped_events_map dropped_events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_bpf")
int observe_bpf_syscalls(struct trace_event_raw_sys_enter *ctx)
{
    struct bpf_activity_event *event;
    __u64 pid_tgid;
    __u64 uid_gid;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __u32 zero = 0;
        __u64 *dropped = bpf_map_lookup_elem(&dropped_events, &zero);
        if (dropped)
            __sync_fetch_and_add(dropped, 1);
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));
    pid_tgid = bpf_get_current_pid_tgid();
    uid_gid = bpf_get_current_uid_gid();
    event->timestamp_ns = bpf_ktime_get_ns();
    event->pid = pid_tgid >> 32;
    event->uid = (__u32)uid_gid;
    event->command = (__u32)ctx->args[0];
    event->reserved = 0;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
