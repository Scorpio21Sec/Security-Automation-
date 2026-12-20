package main

import (
	"flag"
	"fmt"
	"os"

	"defensive-ebpf-monitor/internal/inventory"
)

func runInventory(args []string) int {
	flags := flag.NewFlagSet("monitor inventory", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	programsPath := flags.String("programs", "", "bpftool prog show -j JSON file")
	dumpDir := flags.String("dumps", "", "optional directory of <program-id>.txt translated bpftool dumps")
	jsonOutput := flags.Bool("json", false, "write one JSON report")
	flags.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: monitor inventory -programs <bpftool-prog-show.json> [-dumps <translated-dump-directory>] [-json]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *programsPath == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	file, err := os.Open(*programsPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Program inventory:", err)
		return 2
	}
	report, analyzeErr := inventory.Analyze(file, *dumpDir)
	closeErr := file.Close()
	if analyzeErr != nil {
		fmt.Fprintln(os.Stderr, "Cannot analyze inventory:", analyzeErr)
		return 2
	}
	if closeErr != nil {
		fmt.Fprintln(os.Stderr, "Cannot close inventory:", closeErr)
		return 2
	}
	if *jsonOutput {
		encoded, err := inventory.MarshalReport(report)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Cannot encode report:", err)
			return 2
		}
		if _, err := fmt.Fprintln(os.Stdout, string(encoded)); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot write report:", err)
			return 2
		}
	} else if _, err := fmt.Fprint(os.Stdout, inventory.FormatReport(report)); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write report:", err)
		return 2
	}
	return 0
}
