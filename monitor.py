#!/usr/bin/env python3
"""Summarize Linux audit records for bpf() syscall activity."""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
from pathlib import Path
from typing import Iterable, Iterator


EVENT_RE = re.compile(r"msg=audit\((?P<timestamp>[^:)]+):(?P<serial>\d+)\)")
FIELD_RE = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>\"[^\"]*\"|[^\s]+)")

# Linux audit arch values. Keep architecture resolution explicit: syscall
# numbers differ across architectures, so unknown values must not be guessed.
ARCH_NAMES = {
    "c000003e": "x86_64",
    "40000003": "i386",
    "c00000b7": "aarch64",
    "40000028": "arm",
    "c00000f3": "riscv64",
}
SYSCALL_BPF = {
    "x86_64": 321,
    "i386": 357,
    "aarch64": 280,
    "arm": 386,
    "riscv64": 280,
}
BPF_COMMANDS = {
    0: "BPF_MAP_CREATE",
    1: "BPF_MAP_LOOKUP_ELEM",
    2: "BPF_MAP_UPDATE_ELEM",
    3: "BPF_MAP_DELETE_ELEM",
    4: "BPF_MAP_GET_NEXT_KEY",
    5: "BPF_PROG_LOAD",
    6: "BPF_OBJ_PIN",
    7: "BPF_OBJ_GET",
    8: "BPF_PROG_ATTACH",
    9: "BPF_PROG_DETACH",
    10: "BPF_PROG_TEST_RUN",
    11: "BPF_PROG_GET_NEXT_ID",
    12: "BPF_MAP_GET_NEXT_ID",
    13: "BPF_PROG_GET_FD_BY_ID",
    14: "BPF_MAP_GET_FD_BY_ID",
    15: "BPF_OBJ_GET_INFO_BY_FD",
    16: "BPF_PROG_QUERY",
    17: "BPF_RAW_TRACEPOINT_OPEN",
    18: "BPF_BTF_LOAD",
    19: "BPF_BTF_GET_FD_BY_ID",
    20: "BPF_TASK_FD_QUERY",
    21: "BPF_MAP_LOOKUP_AND_DELETE_ELEM",
    22: "BPF_MAP_FREEZE",
    23: "BPF_BTF_GET_NEXT_ID",
    24: "BPF_MAP_LOOKUP_BATCH",
    25: "BPF_MAP_LOOKUP_AND_DELETE_BATCH",
    26: "BPF_MAP_UPDATE_BATCH",
    27: "BPF_MAP_DELETE_BATCH",
    28: "BPF_LINK_CREATE",
    29: "BPF_LINK_UPDATE",
    30: "BPF_LINK_GET_FD_BY_ID",
    31: "BPF_LINK_GET_NEXT_ID",
    32: "BPF_ENABLE_STATS",
    33: "BPF_ITER_CREATE",
    34: "BPF_LINK_DETACH",
    35: "BPF_PROG_BIND_MAP",
}
COMMAND_REVIEW_REASONS = {
    5: "BPF program load request",
    8: "BPF program attach request",
    28: "BPF link create request",
}
MAX_LINE_CHARS = 1_048_576
MAX_EVENT_CHARS = 4 * 1024 * 1024
MAX_RECORDS_PER_EVENT = 1_024
MAX_EXECUTABLE_CHARS = 4_096
MAX_BASELINE_PAIRS = 10_000
RELEVANT_AUDIT_RECORDS = {"SYSCALL", "PROCTITLE"}


def parse_fields(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for match in FIELD_RE.finditer(line):
        value = match.group("value")
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        result[match.group("key")] = value
    return result


def safe_display(value: object) -> str:
    """Escape control characters before writing untrusted log fields to a terminal."""
    return str(value).encode("unicode_escape").decode("ascii")


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value, 16)
        except ValueError:
            return None


def parse_hex_arg(value: str | None) -> int | None:
    """Audit syscall argument fields a0..a3 are recorded as hexadecimal."""
    if value is None:
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def bounded_lines(handle: Iterable[str]) -> Iterator[str]:
    """Read line-sized input with a hard cap before JSON or field parsing."""
    read_line = getattr(handle, "readline", None)
    if read_line is None:
        for line_number, line in enumerate(handle, start=1):
            if len(line) > MAX_LINE_CHARS:
                raise ValueError(f"input line {line_number} exceeds {MAX_LINE_CHARS} characters")
            yield line
        return

    line_number = 0
    while True:
        line = read_line(MAX_LINE_CHARS + 1)
        if not line:
            return
        line_number += 1
        if len(line) > MAX_LINE_CHARS:
            raise ValueError(f"input line {line_number} exceeds {MAX_LINE_CHARS} characters")
        yield line


def audit_groups(lines: Iterable[str]) -> Iterator[tuple[str, str, str, list[dict[str, str]]]]:
    """Yield contiguous audit event groups, avoiding loading a whole log into memory."""
    current_id: str | None = None
    current_timestamp = ""
    current_serial = ""
    records: list[dict[str, str]] = []
    current_record_count = 0
    current_event_chars = 0
    for line in lines:
        event_match = EVENT_RE.search(line)
        if not event_match:
            continue
        serial = event_match.group("serial")
        event_id = f"{event_match.group('timestamp')}:{serial}"
        record_type_match = re.search(r"\btype=([A-Z0-9_]+)", line)
        if not record_type_match:
            continue
        if current_id is not None and event_id != current_id:
            yield current_id, current_timestamp, current_serial, records
            records = []
            current_record_count = 0
            current_event_chars = 0
        current_id = event_id
        current_timestamp = event_match.group("timestamp")
        current_serial = serial
        current_record_count += 1
        current_event_chars += len(line)
        if current_event_chars > MAX_EVENT_CHARS:
            raise ValueError(f"audit event {event_id} exceeds {MAX_EVENT_CHARS} characters")
        if current_record_count > MAX_RECORDS_PER_EVENT:
            raise ValueError(f"audit event {event_id} exceeds {MAX_RECORDS_PER_EVENT} records")
        record_type = record_type_match.group(1)
        if record_type in RELEVANT_AUDIT_RECORDS:
            records.append({"type": record_type, **parse_fields(line)})
    if current_id is not None:
        yield current_id, current_timestamp, current_serial, records


def iter_audit_bpf_events(lines: Iterable[str]) -> Iterator[dict[str, object]]:
    for event_id, timestamp, serial, records in audit_groups(lines):
        syscall_record = next((r for r in records if r["type"] == "SYSCALL"), None)
        if not syscall_record:
            continue
        arch = ARCH_NAMES.get(syscall_record.get("arch", "").lower(), "unknown")
        syscall_num = parse_int(syscall_record.get("syscall"))
        if syscall_record.get("syscall") == "bpf":
            is_bpf = True
        else:
            is_bpf = arch != "unknown" and syscall_num == SYSCALL_BPF.get(arch)
        if not is_bpf:
            continue

        command_num = parse_hex_arg(syscall_record.get("a0"))
        command = BPF_COMMANDS.get(command_num, f"UNKNOWN_{command_num}")
        proctitle = next((r.get("proctitle") for r in records if r.get("proctitle")), None)
        successful = syscall_record.get("success", "unknown")
        risk = "info"
        reasons: list[str] = []
        if command_num in COMMAND_REVIEW_REASONS:
            risk = "review"
            reasons.append(COMMAND_REVIEW_REASONS[command_num])
        if successful == "no":
            reasons.append("syscall failed")

        yield {
            "event": event_id,
            "timestamp": timestamp,
            "serial": serial,
            "arch": arch,
            "command": command,
            "command_id": command_num,
            "risk": risk,
            "success": syscall_record.get("success", "unknown"),
            "exit": syscall_record.get("exit", "unknown"),
            "pid": syscall_record.get("pid", "unknown"),
            "ppid": syscall_record.get("ppid", "unknown"),
            "uid": syscall_record.get("uid", "unknown"),
            "comm": syscall_record.get("comm", "unknown").strip('"'),
            "exe": syscall_record.get("exe", "unknown").strip('"'),
            "program_title": proctitle,
            "reasons": reasons,
        }


def iter_json_bpf_events(lines: Iterable[str]) -> Iterator[dict[str, object]]:
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON on line {line_number}: {exc.msg}") from exc
        except RecursionError as exc:
            raise ValueError(f"JSON nesting is too deep on line {line_number}") from exc
        if not isinstance(record, dict) or type(record.get("command_id")) is not int:
            raise ValueError(f"line {line_number} is not a BPF event JSON object")

        command_id = record["command_id"]
        command = record.get("command")
        if not isinstance(command, str) or not command:
            command = BPF_COMMANDS.get(command_id, f"UNKNOWN_{command_id}")
        risk = "review" if command_id in COMMAND_REVIEW_REASONS else "info"
        reasons = [COMMAND_REVIEW_REASONS[command_id]] if command_id in COMMAND_REVIEW_REASONS else []
        timestamp_ns = record.get("timestamp_ns_since_boot", "unknown")
        pid = record.get("pid", "unknown")
        uid = record.get("uid", "unknown")
        comm = record.get("comm", "unknown")
        if type(timestamp_ns) is not int and not isinstance(timestamp_ns, str):
            timestamp_ns = "unknown"
        if type(pid) is not int:
            pid = "unknown"
        if type(uid) is not int:
            uid = "unknown"
        if not isinstance(comm, str):
            comm = "unknown"
        yield {
            "event": f"libbpf:{timestamp_ns}:{pid}",
            "timestamp": f"{timestamp_ns} ns since boot",
            "serial": str(line_number),
            "arch": "unknown",
            "command": str(command),
            "command_id": command_id,
            "risk": risk,
            "success": "unknown",
            "exit": "unknown",
            "pid": pid,
            "ppid": "unknown",
            "uid": uid,
            "comm": comm,
            "exe": "unknown",
            "program_title": None,
            "reasons": reasons,
        }


def iter_bpf_events(lines: Iterable[str]) -> Iterator[dict[str, object]]:
    """Autodetect raw audit records or JSONL from the libbpf observer."""
    iterator = iter(lines)
    for first_line in iterator:
        if first_line.strip():
            combined = itertools.chain((first_line,), iterator)
            if first_line.lstrip().startswith("{"):
                yield from iter_json_bpf_events(combined)
            else:
                yield from iter_audit_bpf_events(combined)
            return


def iter_events_from_path(path: Path) -> Iterator[dict[str, object]]:
    if str(path) == "-":
        yield from iter_bpf_events(bounded_lines(sys.stdin))
        return
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        yield from iter_bpf_events(bounded_lines(handle))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", type=Path, help="audit log, libbpf JSONL file, or '-' for stdin")
    parser.add_argument("--jsonl", action="store_true", help="print one JSON object per event")
    parser.add_argument(
        "--baseline",
        type=Path,
        help="optional known-good audit log; flags executable/command pairs absent from it",
    )
    args = parser.parse_args()
    if args.baseline is not None and str(args.baseline) == "-":
        parser.error("--baseline must be a file path; '-' is reserved for the main input")

    try:
        baseline_pairs: set[tuple[str, str]] | None = None
        if args.baseline:
            baseline_pairs = set()
            for event in iter_events_from_path(args.baseline):
                executable = str(event["exe"])
                if executable != "unknown" and len(executable) <= MAX_EXECUTABLE_CHARS:
                    baseline_pairs.add((executable, str(event["command"])))
                    if len(baseline_pairs) > MAX_BASELINE_PAIRS:
                        raise ValueError(
                            f"baseline exceeds {MAX_BASELINE_PAIRS} distinct executable/command pairs"
                        )

        found_event = False
        for event in iter_events_from_path(args.logfile):
            found_event = True
            if baseline_pairs is not None:
                executable = str(event["exe"])
                match = None
                if executable != "unknown":
                    match = (executable, str(event["command"])) in baseline_pairs
                    if not match:
                        event["risk"] = "review"
                        event["reasons"].append(
                            "executable/command pair is absent from the supplied baseline"
                        )
                event["baseline_match"] = match

            if args.jsonl:
                print(json.dumps(event, sort_keys=True))
            else:
                print(
                    f"[{event['risk'].upper():6}] {safe_display(event['timestamp'])} "
                    f"{safe_display(event['command'])} pid={safe_display(event['pid'])} "
                    f"uid={safe_display(event['uid'])} comm={safe_display(event['comm'])} "
                    f"exe={safe_display(event['exe'])}"
                )
                for reason in event["reasons"]:
                    print(f"         - {reason}")
        if not found_event:
            print("No BPF syscall events found in the selected log.")
    except (OSError, ValueError) as exc:
        print(f"Cannot process input: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
