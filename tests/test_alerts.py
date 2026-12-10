"""Tests for the SQLite alert triage store."""

from __future__ import annotations

from conftest import dt
from src.alerts import (
    clear_dataset,
    count_alerts,
    init_db,
    insert_alerts,
    list_alerts,
    set_status,
)
from src.rules import Alert


def _alert(rule="R1_AFTER_HOURS_PHI", severity="High", user="jdoe"):
    return Alert(
        rule_id=rule,
        severity=severity,
        title="After-hours PHI access",
        detail="test detail",
        timestamp=dt(1, 23, 10),
        username=user,
        uid=1001,
        evidence="/srv/phi/x.txt",
    )


def test_insert_and_list_round_trip(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    ids = insert_alerts(conn, [_alert(), _alert(severity="Critical", user="mlee")],
                        dataset="incident")
    assert len(ids) == 2
    stored = list_alerts(conn)
    assert len(stored) == 2
    assert stored[0].id in ids
    assert stored[0].status == "open"
    assert stored[0].rule_id == "R1_AFTER_HOURS_PHI"


def test_count_alerts_by_severity_and_status(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    insert_alerts(conn, [_alert(), _alert(severity="Critical")], dataset="d1")
    counts = count_alerts(conn)
    assert counts["total"] == 2
    assert counts["by_severity"] == {"High": 1, "Critical": 1}
    assert counts["by_status"] == {"open": 2}


def test_count_alerts_scoped_to_dataset(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    insert_alerts(conn, [_alert()], dataset="normal_week")
    insert_alerts(conn, [_alert(), _alert()], dataset="incident")
    assert count_alerts(conn, "incident")["total"] == 2
    assert count_alerts(conn, "normal_week")["total"] == 1


def test_set_status_valid_and_invalid(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    (alert_id,) = insert_alerts(conn, [_alert()], dataset="d1")
    assert set_status(conn, alert_id, "investigating") is True
    assert list_alerts(conn)[0].status == "investigating"
    assert set_status(conn, alert_id, "resolved") is True
    assert set_status(conn, alert_id, "bogus") is False
    assert set_status(conn, 9999, "resolved") is False


def test_list_alerts_filters(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    (a1,) = insert_alerts(conn, [_alert()], dataset="d1")
    insert_alerts(conn, [_alert(severity="Critical")], dataset="d1")
    set_status(conn, a1, "resolved")
    assert len(list_alerts(conn, status="resolved")) == 1
    assert len(list_alerts(conn, severity="Critical")) == 1
    assert len(list_alerts(conn, status="open")) == 1


def test_clear_dataset_removes_only_that_dataset(tmp_path):
    conn = init_db(tmp_path / "alerts.db")
    insert_alerts(conn, [_alert()], dataset="d1")
    insert_alerts(conn, [_alert()], dataset="d2")
    assert clear_dataset(conn, "d1") == 1
    assert count_alerts(conn)["total"] == 1
    assert count_alerts(conn, "d2")["total"] == 1


def test_init_db_is_idempotent(tmp_path):
    path = tmp_path / "alerts.db"
    conn = init_db(path)
    insert_alerts(conn, [_alert()], dataset="d1")
    conn.close()
    conn2 = init_db(path)
    assert count_alerts(conn2)["total"] == 1
