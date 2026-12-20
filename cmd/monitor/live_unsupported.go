//go:build !linux || android

package main

import "errors"

func runLive(_ string) error {
	return errors.New("live eBPF tracepoint mode requires a supported Linux kernel; use saved audit or JSONL logs on this platform")
}
