"""Parser for auditd-style logs.

Handles the record types this lab generates (and that real auditd emits):

* ``type=SYSCALL`` — one per syscall, carries auid/uid/exe/comm/success.
* ``type=PATH`` — one per pathname touched by the syscall, carries ``name=``.
* ``type=EXECVE`` — argv of an execve syscall.
* ``type=USER_LOGIN`` / ``type=USER_LOGOUT`` — authentication events.

Records sharing one ``msg=audit(<epoch>.<ms>:<serial>)`` id are grouped
into a single :class:`Event`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

AUDIT_LINE_RE = re.compile(
    r"^type=(\S+)\s+msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$"
)
FIELD_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')

# Linux x86_64 syscall numbers used by the synthetic logs.
SYSCALL_NAMES = {
    2: "open",
    59: "execve",
    257: "openat",
}

# Syscalls that open a file (PATH records carry the filename).
OPEN_SYSCALLS = {2, 257}


def _unquote(value: str) -> str:
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def parse_fields(body: str) -> dict[str, str]:
    """Parse ``key=value`` pairs; values may be double-quoted."""
    out: dict[str, str] = {}
    for match in FIELD_RE.finditer(body):
        out[match.group(1)] = _unquote(match.group(2))
    return out


@dataclass
class AuditRecord:
    """One raw auditd record line."""

    record_type: str
    audit_id: str
    timestamp: datetime
    fields: dict[str, str]

    @property
    def msg_id(self) -> str:
        return self.audit_id


def parse_audit_line(line: str) -> AuditRecord | None:
    """Parse one auditd log line. Returns None for blank/unparseable lines."""
    line = line.strip()
    if not line:
        return None
    match = AUDIT_LINE_RE.match(line)
    if not match:
        return None
    record_type, sec, ms, serial, body = match.groups()
    ts = datetime.fromtimestamp(
        int(sec) + int(ms) / 1000.0, tz=timezone.utc
    )
    return AuditRecord(
        record_type=record_type,
        audit_id=f"{sec}.{ms}:{serial}",
        timestamp=ts,
        fields=parse_fields(body),
    )


@dataclass
class Event:
    """One logical event assembled from one or more audit records."""

    timestamp: datetime
    audit_id: str
    event_type: str  # file_open | execve | login | logout | syscall
    auid: int | None = None
    uid: int | None = None
    exe: str | None = None
    comm: str | None = None
    syscall: int | None = None
    syscall_name: str | None = None
    success: bool | None = None
    paths: list[str] = field(default_factory=list)
    argv: list[str] = field(default_factory=list)
    source_addr: str | None = None
    terminal: str | None = None
    result: str | None = None
    raw_types: list[str] = field(default_factory=list)

    @property
    def username(self) -> str | None:
        return None  # resolved by callers via the user directory

    @property
    def phi_paths(self) -> list[str]:
        return [p for p in self.paths if is_phi_path(p)]

    def touches_phi(self) -> bool:
        return bool(self.phi_paths) or any(is_phi_path(a) for a in self.argv)


def is_phi_path(path: str, phi_root: str = "/srv/phi") -> bool:
    """True when *path* is inside the (synthetic) PHI directory tree."""
    return path == phi_root or path.startswith(phi_root.rstrip("/") + "/")


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _build_event(records: list[AuditRecord]) -> Event:
    first = records[0]
    event = Event(
        timestamp=first.timestamp,
        audit_id=first.audit_id,
        event_type="syscall",
        raw_types=[r.record_type for r in records],
    )
    for rec in records:
        f = rec.fields
        if rec.record_type == "SYSCALL":
            event.syscall = _to_int(f.get("syscall"))
            event.syscall_name = SYSCALL_NAMES.get(event.syscall or -1)
            event.auid = _to_int(f.get("auid"))
            event.uid = _to_int(f.get("uid"))
            event.exe = f.get("exe")
            event.comm = f.get("comm")
            if "success" in f:
                event.success = f["success"].lower() == "yes"
            if event.syscall in OPEN_SYSCALLS:
                event.event_type = "file_open"
            elif event.syscall == 59:
                event.event_type = "execve"
        elif rec.record_type == "PATH":
            name = f.get("name")
            if name:
                event.paths.append(name)
        elif rec.record_type == "EXECVE":
            argc = _to_int(f.get("argc")) or 0
            event.argv = [f.get(f"a{i}", "") for i in range(argc)]
            event.event_type = "execve"
        elif rec.record_type in ("USER_LOGIN", "USER_LOGOUT"):
            event.event_type = (
                "login" if rec.record_type == "USER_LOGIN" else "logout"
            )
            event.auid = _to_int(f.get("auid"))
            event.uid = _to_int(f.get("uid"))
            event.source_addr = f.get("addr")
            event.terminal = f.get("terminal")
            # auditd puts the result inside the quoted msg='...' value, so
            # the field regex also surfaces it as a top-level res= field.
            result = f.get("res") or ""
            msg = f.get("msg", "")
            if "success" in result or "res=success" in msg or "result=success" in msg:
                event.result = "success"
                event.success = True
            elif "failed" in result or "res=failed" in msg or "result=failed" in msg:
                event.result = "failed"
                event.success = False
    return event


def parse_log_text(text: str) -> list[Event]:
    """Parse auditd-style log text into grouped events, in time order."""
    groups: dict[str, list[AuditRecord]] = {}
    order: list[str] = []
    for line in text.splitlines():
        rec = parse_audit_line(line)
        if rec is None:
            continue
        if rec.audit_id not in groups:
            groups[rec.audit_id] = []
            order.append(rec.audit_id)
        groups[rec.audit_id].append(rec)
    events = [_build_event(groups[aid]) for aid in order]
    events.sort(key=lambda e: e.timestamp)
    return events


def parse_log_file(path: str | Path) -> list[Event]:
    """Parse an auditd-style log file into grouped events."""
    return parse_log_text(Path(path).read_text(encoding="utf-8"))
