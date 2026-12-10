"""Tests for the auditd-style log parser."""

from __future__ import annotations

from datetime import datetime, timezone

from conftest import dt, login_line, syscall_execve, syscall_open
from src.audit_parser import (
    is_phi_path,
    parse_audit_line,
    parse_fields,
    parse_log_file,
    parse_log_text,
)


def test_parse_fields_handles_quoted_values():
    fields = parse_fields('comm="cat" exe="/usr/bin/cat" auid=1001 success=yes')
    assert fields == {
        "comm": "cat",
        "exe": "/usr/bin/cat",
        "auid": "1001",
        "success": "yes",
    }


def test_parse_audit_line_returns_none_for_blank_and_garbage():
    assert parse_audit_line("") is None
    assert parse_audit_line("   ") is None
    assert parse_audit_line("not an audit line") is None


def test_parse_audit_line_extracts_type_timestamp_and_id():
    rec = parse_audit_line(
        'type=SYSCALL msg=audit(1764552873.123:456): syscall=257 auid=1001'
    )
    assert rec is not None
    assert rec.record_type == "SYSCALL"
    assert rec.audit_id == "1764552873.123:456"
    assert rec.timestamp == datetime.fromtimestamp(
        1764552873.123, tz=timezone.utc
    )
    assert rec.fields["syscall"] == "257"


def test_syscall_plus_path_group_into_file_open_event():
    text = syscall_open(dt(1, 10, 0), 1001, "/srv/phi/patients/PAT-0001/record.txt", 1)
    events = parse_log_text(text)
    assert len(events) == 1
    ev = events[0]
    assert ev.event_type == "file_open"
    assert ev.auid == 1001
    assert ev.exe == "/usr/bin/cat"
    assert ev.paths == ["/srv/phi/patients/PAT-0001/record.txt"]
    assert ev.success is True
    assert ev.touches_phi() is True


def test_execve_event_carries_argv():
    text = syscall_execve(dt(1, 10, 5), 1001, ["tar", "-czf", "/tmp/x.tar.gz"], 7)
    events = parse_log_text(text)
    assert len(events) == 1
    assert events[0].event_type == "execve"
    assert events[0].argv == ["tar", "-czf", "/tmp/x.tar.gz"]
    assert events[0].syscall == 59
    assert events[0].syscall_name == "execve"


def test_login_success_and_failure():
    ok = parse_log_text(login_line(dt(1, 9, 0), 1001, 10, success=True))
    bad = parse_log_text(login_line(dt(1, 9, 1), 1001, 11, success=False))
    assert len(ok) == 1 and ok[0].event_type == "login"
    assert ok[0].success is True and ok[0].result == "success"
    assert len(bad) == 1 and bad[0].success is False and bad[0].result == "failed"
    assert bad[0].source_addr == "10.0.0.5"
    assert bad[0].terminal == "ssh"


def test_unrelated_lines_are_skipped_but_events_survive():
    text = "garbage line\n" + syscall_open(dt(1, 10, 0), 1001, "/etc/passwd", 1)
    events = parse_log_text(text)
    assert len(events) == 1
    assert events[0].touches_phi() is False


def test_events_sorted_by_time():
    text = "\n".join([
        syscall_open(dt(1, 12, 0), 1001, "/srv/phi/a.txt", 2),
        syscall_open(dt(1, 10, 0), 1001, "/srv/phi/b.txt", 1),
    ])
    events = parse_log_text(text)
    assert events[0].timestamp.hour == 10
    assert events[1].timestamp.hour == 12


def test_is_phi_path():
    assert is_phi_path("/srv/phi/patients/PAT-0001/record.txt")
    assert is_phi_path("/srv/phi")
    assert not is_phi_path("/srv/phishing/file.txt")
    assert not is_phi_path("/etc/passwd")
    assert not is_phi_path("/srv/phi-backup/x")


def test_parse_log_file_reads_seeded_normal_week():
    from pathlib import Path

    log = Path(__file__).resolve().parent.parent / "data" / "normal_week.log"
    events = parse_log_file(log)
    assert len(events) == 206
    assert sum(1 for e in events if e.event_type == "file_open") == 149


def test_open_syscall_number_2_also_classifies_as_file_open():
    text = syscall_open(dt(1, 10, 0), 1001, "/srv/phi/x.txt", 1).replace(
        "syscall=257", "syscall=2"
    )
    events = parse_log_text(text)
    assert events[0].event_type == "file_open"
    assert events[0].syscall_name == "open"
