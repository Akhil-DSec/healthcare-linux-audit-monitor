"""Tests for the anomaly detection rules (R1-R6)."""

from __future__ import annotations

from datetime import timedelta

from conftest import dt, login_line, syscall_execve, syscall_open
from src.audit_parser import parse_log_text
from src.fim import FIMChange, FIMResult
from src.rules import (
    Alert,
    run_all_rules,
    rule_after_hours,
    rule_bulk_read,
    rule_export_tool,
    rule_failed_login_burst,
    rule_fim_change,
    rule_terminated_user,
)


def _opens(uid, paths, start, gap_minutes=1):
    text = "\n".join(
        syscall_open(start + timedelta(minutes=i * gap_minutes), uid, p, 100 + i)
        for i, p in enumerate(paths)
    )
    return parse_log_text(text)


def test_r1_fires_outside_shift(users):
    events = _opens(1001, ["/srv/phi/patients/PAT-0001/record.txt"], dt(1, 23, 10))
    alerts = rule_after_hours(events, users)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R1_AFTER_HOURS_PHI"
    assert alerts[0].severity == "High"
    assert alerts[0].username == "jdoe"


def test_r1_quiet_inside_shift_and_for_non_phi(users):
    in_shift = _opens(1001, ["/srv/phi/patients/PAT-0001/record.txt"], dt(1, 10, 0))
    assert rule_after_hours(in_shift, users) == []
    non_phi = _opens(1001, ["/etc/passwd"], dt(1, 23, 10))
    assert rule_after_hours(non_phi, users) == []


def test_r1_boundary_start_of_shift_is_in_shift(users):
    events = _opens(1001, ["/srv/phi/patients/PAT-0001/record.txt"], dt(1, 7, 0))
    assert rule_after_hours(events, users) == []


def test_r2_fires_above_threshold(users, phi_paths):
    events = _opens(1001, phi_paths[:11], dt(1, 10, 0))
    alerts = rule_bulk_read(events, users)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert "11 distinct" in alerts[0].detail


def test_r2_quiet_at_exactly_threshold(users, phi_paths):
    events = _opens(1001, phi_paths[:10], dt(1, 10, 0))
    assert rule_bulk_read(events, users) == []


def test_r2_quiet_when_spread_over_two_hours(users, phi_paths):
    events = _opens(1001, phi_paths[:11], dt(1, 10, 0), gap_minutes=15)
    assert rule_bulk_read(events, users) == []


def test_r2_counts_distinct_files_not_repeated_reads(users, phi_paths):
    events = _opens(1001, [phi_paths[0]] * 15, dt(1, 10, 0))
    assert rule_bulk_read(events, users) == []


def test_r3_fires_for_terminated_user_grouped_by_type_and_day(users):
    text = "\n".join([
        syscall_open(dt(8, 2, 10), 1005, "/srv/phi/patients/PAT-0001/record.txt", 1),
        syscall_open(dt(8, 2, 11), 1005, "/srv/phi/patients/PAT-0002/record.txt", 2),
        login_line(dt(8, 2, 9), 1005, 3, success=True),
    ])
    events = parse_log_text(text)
    alerts = rule_terminated_user(events, users)
    assert len(alerts) == 2  # one per event_type for the day
    assert all(a.severity == "Critical" for a in alerts)
    assert all("terminated 2026-11-28" in a.detail for a in alerts)


def test_r3_quiet_for_active_users(users):
    events = _opens(1001, ["/srv/phi/patients/PAT-0001/record.txt"], dt(1, 10, 0))
    assert rule_terminated_user(events, users) == []


def test_r4_fires_at_five_failures_in_ten_minutes(users):
    lines = [
        login_line(dt(8, 2, m), 1001, 100 + i, success=False)
        for i, m in enumerate([0, 2, 4, 6, 8])
    ]
    events = parse_log_text("\n".join(lines))
    alerts = rule_failed_login_burst(events, users)
    assert len(alerts) == 1
    assert alerts[0].severity == "High"
    assert "5 failed" in alerts[0].detail


def test_r4_quiet_below_threshold_and_when_spread_out(users):
    four = parse_log_text("\n".join(
        login_line(dt(8, 2, m), 1001, 100 + i, success=False)
        for i, m in enumerate([0, 2, 4, 6])
    ))
    assert rule_failed_login_burst(four, users) == []
    spread = parse_log_text("\n".join(
        login_line(dt(8, 2, 0) + timedelta(minutes=m), 1001, 100 + i, success=False)
        for i, m in enumerate([0, 15, 30, 45, 60])
    ))
    assert rule_failed_login_burst(spread, users) == []


def test_r4_ignores_successful_logins(users):
    lines = [login_line(dt(8, 9, m), 1001, 100 + i, success=(i % 2 == 0))
             for i, m in enumerate([0, 1, 2, 3, 4, 5, 6, 7])]
    events = parse_log_text("\n".join(lines))
    assert rule_failed_login_burst(events, users) == []


def _fim_result(changes):
    return FIMResult(root="/tmp/x", baseline_files=3, current_files=3, changes=changes)


def test_r5_modified_phi_file_is_critical():
    result = _fim_result([FIMChange("modified", "phi/patients/a.txt")])
    alerts = rule_fim_change(result)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"
    assert alerts[0].rule_id == "R5_FIM_CHANGE"


def test_r5_modified_config_is_high_not_critical():
    result = _fim_result([FIMChange("modified", "config/auditd.conf")])
    assert rule_fim_change(result)[0].severity == "High"


def test_r5_added_and_deleted_are_high():
    result = _fim_result([
        FIMChange("added", "phi/patients/new.txt"),
        FIMChange("deleted", "phi/patients/a.txt"),
    ])
    alerts = rule_fim_change(result)
    assert len(alerts) == 2
    assert all(a.severity == "High" for a in alerts)


def test_r6_fires_for_export_tool_with_phi_argument(users):
    text = syscall_execve(
        dt(8, 3, 10), 1001, ["tar", "-czf", "/tmp/x.tar.gz", "/srv/phi"], 1
    )
    events = parse_log_text(text)
    alerts = rule_export_tool(events, users)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical"


def test_r6_fires_for_export_tool_after_recent_phi_access(users):
    text = "\n".join([
        syscall_open(dt(8, 2, 50), 1001, "/srv/phi/patients/PAT-0001/record.txt", 1),
        syscall_execve(dt(8, 3, 15), 1001, ["scp", "/tmp/x.tar.gz", "host:/tmp/"], 2),
    ])
    events = parse_log_text(text)
    alerts = rule_export_tool(events, users)
    assert len(alerts) == 1
    assert alerts[0].severity == "High"


def test_r6_quiet_for_normal_tools_and_stale_phi_access(users):
    text = "\n".join([
        syscall_open(dt(8, 2, 0), 1001, "/srv/phi/patients/PAT-0001/record.txt", 1),
        syscall_execve(dt(8, 2, 5), 1001, ["less", "/srv/phi/patients/PAT-0001/record.txt"], 2),
        syscall_execve(dt(8, 5, 0), 1001, ["scp", "/tmp/x.tar.gz", "host:/tmp/"], 3),
    ])
    events = parse_log_text(text)
    assert rule_export_tool(events, users) == []


def test_run_all_rules_sorts_critical_first(users, phi_paths):
    events = _opens(1005, phi_paths[:11], dt(8, 2, 10))
    alerts = run_all_rules(events, users)
    assert alerts
    assert alerts[0].severity == "Critical"
    severities = [a.severity for a in alerts]
    assert severities == sorted(severities, key=lambda s: {"Critical": 0, "High": 1}[s])


def test_alert_to_dict_carries_hipaa_citations(users, phi_paths):
    events = _opens(1001, phi_paths[:11], dt(1, 10, 0))
    alert = rule_bulk_read(events, users)[0]
    d = alert.to_dict()
    assert d["rule_id"] == "R2_BULK_PHI_READ"
    assert "45 CFR 164.312(b)" in d["hipaa_citations"]
    assert d["status"] == "open"


def test_user_shift_contains_handles_overnight_shift():
    from src.rules import User

    night = User(2001, "nurse2", "Nurse", "active", "22:00", "06:00")
    assert night.shift_contains(dt(1, 23, 30))
    assert night.shift_contains(dt(1, 2, 0))
    assert not night.shift_contains(dt(1, 12, 0))
