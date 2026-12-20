// Package analyzer reads Linux audit logs and JSONL emitted by the live observer.
package analyzer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxLineBytes       = 1 << 20
	maxAuditEventBytes = 4 << 20
	maxRecordsPerEvent = 1024
	maxExecutableBytes = 4096
	maxBaselinePairs   = 10000
)

var (
	eventRE = regexp.MustCompile(`msg=audit\(([^:)]+):(\d+)\)`)
	typeRE  = regexp.MustCompile(`\btype=([A-Z0-9_]+)`)
	fieldRE = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|[^\s]+)`)
)

var archNames = map[string]string{
	"c000003e": "x86_64",
	"40000003": "i386",
	"c00000b7": "aarch64",
	"40000028": "arm",
	"c00000f3": "riscv64",
}

var syscallBPF = map[string]int64{
	"x86_64":  321,
	"i386":    357,
	"aarch64": 280,
	"arm":     386,
	"riscv64": 280,
}

var bpfCommands = map[int]string{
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

var commandReviewReasons = map[int]string{
	5:  "BPF program load request",
	8:  "BPF program attach request",
	28: "BPF link create request",
}

// Event is the normalized output shared by audit and JSONL inputs.
type Event struct {
	Event         string   `json:"event"`
	Timestamp     string   `json:"timestamp"`
	Serial        string   `json:"serial"`
	Arch          string   `json:"arch"`
	Command       string   `json:"command"`
	CommandID     *int     `json:"command_id"`
	Risk          string   `json:"risk"`
	Success       string   `json:"success"`
	Exit          string   `json:"exit"`
	PID           any      `json:"pid"`
	PPID          any      `json:"ppid"`
	UID           any      `json:"uid"`
	Comm          any      `json:"comm"`
	Exe           any      `json:"exe"`
	ProgramTitle  *string  `json:"program_title"`
	Reasons       []string `json:"reasons"`
	BaselineMatch *bool    `json:"baseline_match"`
}

type pair struct {
	executable string
	command    string
}

type auditRecord struct {
	kind   string
	fields map[string]string
}

type auditGroup struct {
	id        string
	timestamp string
	serial    string
	count     int
	bytes     int
	records   []auditRecord
}

// Analyze reads an audit log or observer JSONL stream and writes human-readable
// or JSONL summaries. A nil baseline disables baseline comparison.
func Analyze(input io.Reader, baseline io.Reader, jsonOutput bool, output io.Writer) error {
	var knownPairs map[pair]struct{}
	if baseline != nil {
		knownPairs = make(map[pair]struct{})
		_, err := forEachEvent(baseline, func(event Event) error {
			executable, ok := event.Exe.(string)
			if !ok || executable == "unknown" || len(executable) > maxExecutableBytes {
				return nil
			}
			knownPairs[pair{executable: executable, command: event.Command}] = struct{}{}
			if len(knownPairs) > maxBaselinePairs {
				return fmt.Errorf("baseline exceeds %d distinct executable/command pairs", maxBaselinePairs)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("read baseline: %w", err)
		}
	}

	found, err := forEachEvent(input, func(event Event) error {
		if knownPairs != nil {
			executable, ok := event.Exe.(string)
			if ok && executable != "unknown" {
				_, match := knownPairs[pair{executable: executable, command: event.Command}]
				event.BaselineMatch = boolPointer(match)
				if !match {
					event.Risk = "review"
					event.Reasons = append(event.Reasons, "executable/command pair is absent from the supplied baseline")
				}
			} else {
				event.BaselineMatch = nil
			}
		}
		if jsonOutput {
			encoder := json.NewEncoder(output)
			encoder.SetEscapeHTML(true)
			return encoder.Encode(event)
		}
		_, writeErr := fmt.Fprintf(output, "[%s] %s %s pid=%s uid=%s comm=%s exe=%s\n",
			strings.ToUpper(event.Risk), safeDisplay(event.Timestamp), safeDisplay(event.Command),
			safeDisplay(event.PID), safeDisplay(event.UID), safeDisplay(event.Comm), safeDisplay(event.Exe))
		if writeErr != nil {
			return writeErr
		}
		for _, reason := range event.Reasons {
			if _, writeErr = fmt.Fprintf(output, "         - %s\n", safeDisplay(reason)); writeErr != nil {
				return writeErr
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		_, err = fmt.Fprintln(output, "No BPF syscall events found in the selected log.")
	}
	return err
}

func boolPointer(value bool) *bool { return &value }

func safeDisplay(value any) string {
	text := fmt.Sprint(value)
	var result strings.Builder
	for _, r := range text {
		if unicode.IsControl(r) {
			if r <= 0xffff {
				fmt.Fprintf(&result, "\\u%04x", r)
			} else {
				fmt.Fprintf(&result, "\\U%08x", r)
			}
		} else {
			result.WriteRune(r)
		}
	}
	return result.String()
}

func newScanner(reader io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), maxLineBytes)
	return scanner
}

func forEachEvent(reader io.Reader, visit func(Event) error) (bool, error) {
	scanner := newScanner(reader)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "{") {
			found := false
			for {
				if strings.TrimSpace(line) != "" {
					event, err := parseJSONEvent(line, lineNumber)
					if err != nil {
						return found, err
					}
					if err := visit(event); err != nil {
						return found, err
					}
					found = true
				}
				if !scanner.Scan() {
					if err := scanner.Err(); err != nil {
						return found, fmt.Errorf("read input (lines are limited to %d bytes): %w", maxLineBytes, err)
					}
					return found, nil
				}
				lineNumber++
				line = scanner.Text()
			}
		}
		found, err := processAudit(scanner, line, lineNumber, visit)
		if err != nil {
			return found, err
		}
		if scanErr := scanner.Err(); scanErr != nil {
			return found, fmt.Errorf("read input (lines are limited to %d bytes): %w", maxLineBytes, scanErr)
		}
		return found, nil
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("read input (lines are limited to %d bytes): %w", maxLineBytes, err)
	}
	return false, nil
}

func processAudit(scanner *bufio.Scanner, firstLine string, lineNumber int, visit func(Event) error) (bool, error) {
	var group *auditGroup
	found := false
	processLine := func(line string, number int) error {
		matches := eventRE.FindStringSubmatch(line)
		if matches == nil {
			return nil
		}
		typeMatch := typeRE.FindStringSubmatch(line)
		if typeMatch == nil {
			return nil
		}
		serial := matches[2]
		id := matches[1] + ":" + serial
		if group != nil && group.id != id {
			event, ok := eventFromAuditGroup(*group)
			if ok {
				if err := visit(event); err != nil {
					return err
				}
				found = true
			}
			group = nil
		}
		if group == nil {
			group = &auditGroup{id: id, timestamp: matches[1], serial: serial}
		}
		group.bytes += len(line)
		if group.bytes > maxAuditEventBytes {
			return fmt.Errorf("audit event %s exceeds %d bytes (at input line %d)", id, maxAuditEventBytes, number)
		}
		group.count++
		if group.count > maxRecordsPerEvent {
			return fmt.Errorf("audit event %s exceeds %d records (at input line %d)", id, maxRecordsPerEvent, number)
		}
		kind := typeMatch[1]
		if kind == "SYSCALL" || kind == "PROCTITLE" {
			group.records = append(group.records, auditRecord{kind: kind, fields: parseFields(line)})
		}
		return nil
	}

	if err := processLine(firstLine, lineNumber); err != nil {
		return found, err
	}
	for scanner.Scan() {
		lineNumber++
		if err := processLine(scanner.Text(), lineNumber); err != nil {
			return found, err
		}
	}
	if err := scanner.Err(); err != nil {
		return found, fmt.Errorf("read input (lines are limited to %d bytes): %w", maxLineBytes, err)
	}
	if group != nil {
		event, ok := eventFromAuditGroup(*group)
		if ok {
			if err := visit(event); err != nil {
				return found, err
			}
			found = true
		}
	}
	return found, nil
}

func parseFields(line string) map[string]string {
	fields := make(map[string]string)
	for _, match := range fieldRE.FindAllStringSubmatch(line, -1) {
		value := match[2]
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		fields[match[1]] = value
	}
	return fields
}

func parseInt(value string) (int64, bool) {
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseInt(value, 0, 64)
	if err == nil {
		return parsed, true
	}
	parsed, err = strconv.ParseInt(value, 16, 64)
	return parsed, err == nil
}

func parseHex(value string) (int, bool) {
	parsed, err := strconv.ParseUint(value, 16, 32)
	if err != nil {
		return 0, false
	}
	return int(parsed), true
}

func eventFromAuditGroup(group auditGroup) (Event, bool) {
	var syscall map[string]string
	var title *string
	for _, record := range group.records {
		if record.kind == "SYSCALL" && syscall == nil {
			syscall = record.fields
		}
		if record.kind == "PROCTITLE" {
			if value := record.fields["proctitle"]; value != "" {
				copy := value
				title = &copy
			}
		}
	}
	if syscall == nil {
		return Event{}, false
	}
	arch := archNames[strings.ToLower(syscall["arch"])]
	if arch == "" {
		arch = "unknown"
	}
	syscallNumber, syscallNumberOK := parseInt(syscall["syscall"])
	isBPF := syscall["syscall"] == "bpf" || (syscallNumberOK && arch != "unknown" && syscallNumber == syscallBPF[arch])
	if !isBPF {
		return Event{}, false
	}
	commandNumber, commandOK := parseHex(syscall["a0"])
	command := "UNKNOWN_UNKNOWN"
	var commandID *int
	if commandOK {
		commandID = &commandNumber
		if known, ok := bpfCommands[commandNumber]; ok {
			command = known
		} else {
			command = fmt.Sprintf("UNKNOWN_%d", commandNumber)
		}
	}
	risk := "info"
	reasons := make([]string, 0, 2)
	if reason, ok := commandReviewReasons[commandNumber]; commandOK && ok {
		risk = "review"
		reasons = append(reasons, reason)
	}
	success := valueOr(syscall["success"], "unknown")
	if success == "no" {
		reasons = append(reasons, "syscall failed")
	}
	return Event{
		Event: group.id, Timestamp: group.timestamp, Serial: group.serial, Arch: arch,
		Command: command, CommandID: commandID, Risk: risk, Success: success,
		Exit: valueOr(syscall["exit"], "unknown"), PID: valueOr(syscall["pid"], "unknown"),
		PPID: valueOr(syscall["ppid"], "unknown"), UID: valueOr(syscall["uid"], "unknown"),
		Comm: valueOr(syscall["comm"], "unknown"), Exe: valueOr(syscall["exe"], "unknown"),
		ProgramTitle: title, Reasons: reasons,
	}, true
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

type jsonRecord struct {
	Timestamp json.RawMessage `json:"timestamp_ns_since_boot"`
	PID       json.RawMessage `json:"pid"`
	UID       json.RawMessage `json:"uid"`
	CommandID json.RawMessage `json:"command_id"`
	Command   json.RawMessage `json:"command"`
	Comm      json.RawMessage `json:"comm"`
}

func parseJSONEvent(line string, lineNumber int) (Event, error) {
	var record jsonRecord
	decoder := json.NewDecoder(bytes.NewBufferString(line))
	// Unknown observer fields are intentionally tolerated for forward compatibility.
	if err := decoder.Decode(&record); err != nil {
		return Event{}, fmt.Errorf("invalid JSON on input line %d: %w", lineNumber, err)
	}
	if err := ensureJSONEnd(decoder); err != nil {
		return Event{}, fmt.Errorf("invalid JSON on input line %d: %w", lineNumber, err)
	}
	if len(record.CommandID) == 0 || bytes.Equal(record.CommandID, []byte("null")) {
		return Event{}, fmt.Errorf("input line %d is not a BPF event JSON object", lineNumber)
	}
	var commandID int
	if err := json.Unmarshal(record.CommandID, &commandID); err != nil {
		return Event{}, fmt.Errorf("input line %d has a non-integer command_id", lineNumber)
	}
	command := bpfCommands[commandID]
	if supplied, ok := jsonString(record.Command); ok && supplied != "" {
		command = supplied
	}
	if command == "" {
		command = fmt.Sprintf("UNKNOWN_%d", commandID)
	}
	timestamp := jsonScalarString(record.Timestamp, "unknown")
	pid := jsonInteger(record.PID)
	uid := jsonInteger(record.UID)
	comm := jsonStringValue(record.Comm)
	risk := "info"
	reasons := []string{}
	if reason, ok := commandReviewReasons[commandID]; ok {
		risk = "review"
		reasons = append(reasons, reason)
	}
	return Event{
		Event:     "libbpf:" + timestamp + ":" + scalarOrUnknown(pid),
		Timestamp: timestamp + " ns since boot", Serial: strconv.Itoa(lineNumber), Arch: "unknown",
		Command: command, CommandID: &commandID, Risk: risk, Success: "unknown", Exit: "unknown",
		PID: pid, PPID: "unknown", UID: uid, Comm: comm, Exe: "unknown", ProgramTitle: nil,
		Reasons: reasons,
	}, nil
}

func ensureJSONEnd(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values on one line")
		}
		return err
	}
	return nil
}

func jsonString(raw json.RawMessage) (string, bool) {
	var value string
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func jsonStringValue(raw json.RawMessage) any {
	if value, ok := jsonString(raw); ok {
		return value
	}
	return "unknown"
}

func jsonInteger(raw json.RawMessage) any {
	var value int64
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return "unknown"
	}
	return value
}

func jsonScalarString(raw json.RawMessage, fallback string) string {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return fallback
	}
	if value, ok := jsonString(raw); ok {
		return value
	}
	var value json.Number
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		return value.String()
	}
	return fallback
}

func scalarOrUnknown(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	if value == nil {
		return "unknown"
	}
	return fmt.Sprint(value)
}
