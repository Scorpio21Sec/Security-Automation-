// Package inventory performs offline triage of bpftool program inventories and
// translated instruction dumps. It never loads or changes BPF programs.
package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	maxInventoryBytes = 16 << 20
	maxDumpFileBytes  = 16 << 20
	maxDumpTotalBytes = 64 << 20
	maxPrograms       = 10000
	maxDumpFiles      = 10000
	maxLineBytes      = 1 << 20
)

var sensitiveHelperCall = regexp.MustCompile(`\bcall\s+(bpf_probe_write_user|bpf_override_return|bpf_send_signal(?:_thread)?)\b`)

// Finding identifies an item that needs operator review. It is an indicator,
// not a verdict that the program is malicious.
type Finding struct {
	ProgramID   uint32   `json:"program_id"`
	ProgramType string   `json:"program_type"`
	ProgramName string   `json:"program_name"`
	Indicators  []string `json:"indicators"`
}

// Report summarizes a bpftool inventory and any supplied translated dumps.
type Report struct {
	ProgramsScanned int       `json:"programs_scanned"`
	DumpsScanned    int       `json:"dumps_scanned"`
	Findings        []Finding `json:"findings"`
}

type program struct {
	ID   uint32 `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// Analyze reads bpftool prog show JSON and, optionally, a directory containing
// <program-id>.txt or <program-id>.xlated output from bpftool prog dump xlated.
func Analyze(inventory io.Reader, dumpDir string) (Report, error) {
	data, err := readBounded(inventory, maxInventoryBytes)
	if err != nil {
		return Report{}, fmt.Errorf("read program inventory: %w", err)
	}
	programs, err := decodePrograms(data)
	if err != nil {
		return Report{}, err
	}
	if len(programs) > maxPrograms {
		return Report{}, fmt.Errorf("program inventory exceeds %d entries", maxPrograms)
	}

	byID := make(map[uint32]program, len(programs))
	findings := make(map[uint32][]string)
	for _, p := range programs {
		if _, exists := byID[p.ID]; exists {
			return Report{}, fmt.Errorf("program inventory contains duplicate ID %d", p.ID)
		}
		byID[p.ID] = p
		if strings.TrimSpace(p.Name) == "" {
			findings[p.ID] = append(findings[p.ID], "program has no name; verify it against trusted host inventory")
		}
		if strings.TrimSpace(p.Type) == "" {
			findings[p.ID] = append(findings[p.ID], "program type is missing; verify the inventory source")
		}
	}

	dumpsScanned := 0
	if dumpDir != "" {
		dumpsScanned, err = scanDumpDirectory(dumpDir, byID, findings)
		if err != nil {
			return Report{}, err
		}
	}

	ids := make([]uint32, 0, len(findings))
	for id := range findings {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	result := Report{ProgramsScanned: len(programs), DumpsScanned: dumpsScanned, Findings: make([]Finding, 0, len(ids))}
	for _, id := range ids {
		p := byID[id]
		indicators := findings[id]
		if hasAllSensitiveHelpers(indicators) {
			indicators = append(indicators, "all three high-risk helper families are present; investigate program behavior and provenance")
		}
		result.Findings = append(result.Findings, Finding{
			ProgramID: id, ProgramType: p.Type, ProgramName: p.Name,
			Indicators: indicators,
		})
	}
	return result, nil
}

func decodePrograms(data []byte) ([]program, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("program inventory is empty")
	}

	var entries []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, fmt.Errorf("parse bpftool program inventory: %w", err)
		}
	} else if trimmed[0] == '{' {
		var wrapper struct {
			Programs []json.RawMessage `json:"programs"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("parse bpftool program inventory: %w", err)
		}
		if wrapper.Programs == nil {
			return nil, fmt.Errorf("inventory JSON must be an array or an object with a programs array")
		}
		entries = wrapper.Programs
	} else {
		return nil, fmt.Errorf("program inventory must be a JSON array or object")
	}
	if len(entries) > maxPrograms {
		return nil, fmt.Errorf("program inventory exceeds %d entries", maxPrograms)
	}

	programs := make([]program, 0, len(entries))
	for index, entry := range entries {
		var p program
		if err := json.Unmarshal(entry, &p); err != nil {
			return nil, fmt.Errorf("parse program entry %d: %w", index+1, err)
		}
		if p.ID == 0 {
			return nil, fmt.Errorf("program entry %d has no valid nonzero ID", index+1)
		}
		programs = append(programs, p)
	}
	return programs, nil
}

func scanDumpDirectory(dir string, programs map[uint32]program, findings map[uint32][]string) (int, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, fmt.Errorf("open translated-dump directory: %w", err)
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("translated-dump path %q is not a directory", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, fmt.Errorf("read translated-dump directory: %w", err)
	}
	if len(entries) > maxDumpFiles {
		return 0, fmt.Errorf("translated-dump directory exceeds %d entries", maxDumpFiles)
	}

	var totalBytes int64
	dumpsScanned := 0
	seenHelpers := make(map[uint32]map[string]struct{})
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".txt" && ext != ".xlated" {
			continue
		}
		idText := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		idValue, parseErr := strconv.ParseUint(idText, 10, 32)
		if parseErr != nil || idValue == 0 {
			return dumpsScanned, fmt.Errorf("translated dump %q must be named <program-id>.txt or <program-id>.xlated", entry.Name())
		}
		id := uint32(idValue)
		if _, known := programs[id]; !known {
			return dumpsScanned, fmt.Errorf("translated dump %q refers to program ID %d missing from the inventory", entry.Name(), id)
		}
		filePath := filepath.Join(dir, entry.Name())
		fileInfo, statErr := os.Lstat(filePath)
		if statErr != nil {
			return dumpsScanned, fmt.Errorf("inspect translated dump %q: %w", entry.Name(), statErr)
		}
		if !fileInfo.Mode().IsRegular() {
			return dumpsScanned, fmt.Errorf("translated dump %q is not a regular file", entry.Name())
		}
		if fileInfo.Size() > maxDumpFileBytes {
			return dumpsScanned, fmt.Errorf("translated dump %q exceeds %d bytes", entry.Name(), maxDumpFileBytes)
		}
		file, openErr := os.Open(filePath)
		if openErr != nil {
			return dumpsScanned, fmt.Errorf("open translated dump %q: %w", entry.Name(), openErr)
		}
		helperSet, bytesRead, readErr := readSensitiveHelpers(file, entry.Name())
		closeErr := file.Close()
		if readErr != nil {
			return dumpsScanned, readErr
		}
		if closeErr != nil {
			return dumpsScanned, fmt.Errorf("close translated dump %q: %w", entry.Name(), closeErr)
		}
		totalBytes += bytesRead
		if totalBytes > maxDumpTotalBytes {
			return dumpsScanned, fmt.Errorf("translated dumps exceed %d total bytes", maxDumpTotalBytes)
		}
		dumpsScanned++
		helperNames := make([]string, 0, len(helperSet))
		for helper := range helperSet {
			helperNames = append(helperNames, helper)
		}
		sort.Strings(helperNames)
		for _, helper := range helperNames {
			if seenHelpers[id] == nil {
				seenHelpers[id] = make(map[string]struct{})
			}
			if _, alreadySeen := seenHelpers[id][helper]; alreadySeen {
				continue
			}
			seenHelpers[id][helper] = struct{}{}
			findings[id] = append(findings[id], "translated instructions call "+helper)
		}
	}
	return dumpsScanned, nil
}

func readSensitiveHelpers(reader io.Reader, name string) (map[string]struct{}, int64, error) {
	data, err := readBounded(reader, maxDumpFileBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("read translated dump %q: %w", name, err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxLineBytes)
	helpers := make(map[string]struct{})
	for scanner.Scan() {
		for _, match := range sensitiveHelperCall.FindAllStringSubmatch(scanner.Text(), -1) {
			helpers[match[1]] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, int64(len(data)), fmt.Errorf("read translated dump %q: %w", name, err)
	}
	return helpers, int64(len(data)), nil
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

func hasAllSensitiveHelpers(indicators []string) bool {
	seen := make(map[string]bool, 3)
	for _, indicator := range indicators {
		for _, helper := range []string{"bpf_probe_write_user", "bpf_override_return", "bpf_send_signal"} {
			if strings.Contains(indicator, helper) {
				seen[helper] = true
			}
		}
	}
	return len(seen) == 3
}

// MarshalReport returns stable JSON for command-line output.
func MarshalReport(report Report) ([]byte, error) {
	return json.Marshal(report)
}

// FormatReport returns a readable summary with control characters escaped.
func FormatReport(report Report) string {
	var output strings.Builder
	fmt.Fprintf(&output, "BPF inventory: %d program(s), %d translated dump(s), %d item(s) for review.\n",
		report.ProgramsScanned, report.DumpsScanned, len(report.Findings))
	for _, finding := range report.Findings {
		name := finding.ProgramName
		if name == "" {
			name = "<empty>"
		}
		fmt.Fprintf(&output, "[REVIEW] id=%d type=%s name=%q\n", finding.ProgramID, safeDisplay(finding.ProgramType), safeDisplay(name))
		for _, indicator := range finding.Indicators {
			fmt.Fprintf(&output, "         - %s\n", safeDisplay(indicator))
		}
	}
	if len(report.Findings) == 0 {
		output.WriteString("No configured review indicators found; this does not prove the host is clean.\n")
	}
	return output.String()
}

func safeDisplay(value string) string {
	var result strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&result, "\\u%04x", r)
		} else {
			result.WriteRune(r)
		}
	}
	return result.String()
}
