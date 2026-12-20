package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"defensive-ebpf-monitor/internal/analyzer"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "inventory" {
		os.Exit(runInventory(os.Args[2:]))
	}
	flags := flag.NewFlagSet("monitor", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	jsonOutput := flags.Bool("jsonl", false, "write one JSON object per event")
	baselinePath := flags.String("baseline", "", "optional known-good audit log")
	live := flags.Bool("live", false, "observe bpf() syscalls live (supported Linux only)")
	objectPath := flags.String("object", "ebpf/bpf_activity.bpf.o", "compiled eBPF object for live mode")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: monitor [flags] <audit-log|observer.jsonl|->")
		fmt.Fprintln(os.Stderr, "       monitor -live [-object ebpf/bpf_activity.bpf.o]")
		fmt.Fprintln(os.Stderr, "       monitor inventory -programs <bpftool-prog-show.json> [-dumps <directory>]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *live {
		if flags.NArg() != 0 || *baselinePath != "" || *jsonOutput {
			flags.Usage()
			os.Exit(2)
		}
		if err := runLive(*objectPath); err != nil {
			fmt.Fprintln(os.Stderr, "Live monitor:", err)
			os.Exit(1)
		}
		return
	}
	if flags.NArg() != 1 {
		flags.Usage()
		os.Exit(2)
	}

	input, err := openInput(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "Input:", err)
		os.Exit(2)
	}
	if input != os.Stdin {
		defer input.Close()
	}
	var baseline io.ReadCloser
	if *baselinePath != "" {
		if *baselinePath == "-" {
			fmt.Fprintln(os.Stderr, "Baseline must be a file path; '-' is reserved for input.")
			os.Exit(2)
		}
		baseline, err = os.Open(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Baseline:", err)
			os.Exit(2)
		}
		defer baseline.Close()
	}
	if err := analyzer.Analyze(input, baseline, *jsonOutput, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot process input:", err)
		os.Exit(2)
	}
}

func openInput(path string) (io.ReadCloser, error) {
	if path == "-" {
		return os.Stdin, nil
	}
	return os.Open(path)
}
