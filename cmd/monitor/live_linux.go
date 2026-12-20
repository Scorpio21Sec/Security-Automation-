//go:build linux && !android

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

type activityEvent struct {
	TimestampNS uint64
	PID         uint32
	UID         uint32
	Command     uint32
	Reserved    uint32
	Comm        [16]byte
}

var liveCommandNames = map[uint32]string{
	0: "BPF_MAP_CREATE", 1: "BPF_MAP_LOOKUP_ELEM", 2: "BPF_MAP_UPDATE_ELEM",
	3: "BPF_MAP_DELETE_ELEM", 4: "BPF_MAP_GET_NEXT_KEY", 5: "BPF_PROG_LOAD",
	6: "BPF_OBJ_PIN", 7: "BPF_OBJ_GET", 8: "BPF_PROG_ATTACH", 9: "BPF_PROG_DETACH",
	10: "BPF_PROG_TEST_RUN", 11: "BPF_PROG_GET_NEXT_ID", 12: "BPF_MAP_GET_NEXT_ID",
	13: "BPF_PROG_GET_FD_BY_ID", 14: "BPF_MAP_GET_FD_BY_ID", 15: "BPF_OBJ_GET_INFO_BY_FD",
	16: "BPF_PROG_QUERY", 17: "BPF_RAW_TRACEPOINT_OPEN", 18: "BPF_BTF_LOAD",
	19: "BPF_BTF_GET_FD_BY_ID", 20: "BPF_TASK_FD_QUERY", 21: "BPF_MAP_LOOKUP_AND_DELETE_ELEM",
	22: "BPF_MAP_FREEZE", 23: "BPF_BTF_GET_NEXT_ID", 24: "BPF_MAP_LOOKUP_BATCH",
	25: "BPF_MAP_LOOKUP_AND_DELETE_BATCH", 26: "BPF_MAP_UPDATE_BATCH", 27: "BPF_MAP_DELETE_BATCH",
	28: "BPF_LINK_CREATE", 29: "BPF_LINK_UPDATE", 30: "BPF_LINK_GET_FD_BY_ID",
	31: "BPF_LINK_GET_NEXT_ID", 32: "BPF_ENABLE_STATS", 33: "BPF_ITER_CREATE",
	34: "BPF_LINK_DETACH", 35: "BPF_PROG_BIND_MAP",
}

func runLive(objectPath string) error {
	spec, err := ebpf.LoadCollectionSpec(objectPath)
	if err != nil {
		return fmt.Errorf("load eBPF object %q: %w", objectPath, err)
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load eBPF programs and maps (check kernel BTF, privileges, and kernel support): %w", err)
	}
	defer collection.Close()

	program := collection.Programs["observe_bpf_syscalls"]
	if program == nil {
		return errors.New("eBPF object is missing program observe_bpf_syscalls")
	}
	events := collection.Maps["events"]
	drops := collection.Maps["dropped_events"]
	if events == nil || drops == nil {
		return errors.New("eBPF object must contain events and dropped_events maps")
	}
	attached, err := link.Tracepoint("syscalls", "sys_enter_bpf", program, nil)
	if err != nil {
		return fmt.Errorf("attach syscalls/sys_enter_bpf tracepoint: %w", err)
	}
	defer attached.Close()

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return fmt.Errorf("open eBPF ring buffer: %w", err)
	}
	defer reader.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	readerDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = reader.Close()
		case <-readerDone:
		}
	}()

	dropStop := make(chan struct{})
	dropDone := make(chan struct{})
	go reportDrops(drops, dropStop, dropDone)
	defer func() {
		close(dropStop)
		<-dropDone
	}()

	fmt.Fprintln(os.Stderr, "Observing bpf() syscall metadata. Press Ctrl+C to stop.")
	for {
		record, readErr := reader.Read()
		if readErr != nil {
			if ctx.Err() != nil || errors.Is(readErr, ringbuf.ErrClosed) {
				close(readerDone)
				return nil
			}
			close(readerDone)
			return fmt.Errorf("read eBPF ring buffer: %w", readErr)
		}
		if len(record.RawSample) != 40 {
			fmt.Fprintf(os.Stderr, "Ignoring event with unexpected size %d\n", len(record.RawSample))
			continue
		}
		data := record.RawSample
		commandID := binary.NativeEndian.Uint32(data[16:20])
		command := liveCommandNames[commandID]
		if command == "" {
			command = fmt.Sprintf("UNKNOWN_%d", commandID)
		}
		commBytes := data[24:40]
		if end := strings.IndexByte(string(commBytes), 0); end >= 0 {
			commBytes = commBytes[:end]
		}
		output := struct {
			TimestampNS uint64 `json:"timestamp_ns_since_boot"`
			PID         uint32 `json:"pid"`
			UID         uint32 `json:"uid"`
			CommandID   uint32 `json:"command_id"`
			Command     string `json:"command"`
			Comm        string `json:"comm"`
		}{
			TimestampNS: binary.NativeEndian.Uint64(data[0:8]),
			PID:         binary.NativeEndian.Uint32(data[8:12]),
			UID:         binary.NativeEndian.Uint32(data[12:16]),
			CommandID:   commandID, Command: command, Comm: string(commBytes),
		}
		if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
			close(readerDone)
			return fmt.Errorf("write JSON event: %w", err)
		}
	}
}

func reportDrops(drops *ebpf.Map, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var previous uint64
	var zero uint32
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			var total uint64
			if err := drops.Lookup(&zero, &total); err == nil && total > previous {
				fmt.Fprintf(os.Stderr, "Warning: ring buffer dropped %d event(s) total\n", total)
				previous = total
			}
		}
	}
}
