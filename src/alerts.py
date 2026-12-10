"""Alert triage queue backed by SQLite.

One row per alert. Triage statuses: ``open``, ``investigating``,
``resolved``, ``false_positive``. The CLI and the Streamlit dashboard share
this store.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

from .rules import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    username TEXT,
    uid INTEGER,
    evidence TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    dataset TEXT,
    created_at TEXT NOT NULL
);
"""

VALID_STATUSES = {"open", "investigating", "resolved", "false_positive"}


def init_db(path: str | Path) -> sqlite3.Connection:
    """Open (creating if needed) the alert database and ensure the schema."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def insert_alerts(
    conn: sqlite3.Connection, alerts: list[Alert], dataset: str | None = None
) -> list[int]:
    """Insert alerts, returning their row ids. Caller sets alert.id."""
    now = datetime.now().isoformat(timespec="seconds")
    ids: list[int] = []
    for alert in alerts:
        cur = conn.execute(
            "INSERT INTO alerts (rule_id, severity, title, detail, timestamp,"
            " username, uid, evidence, status, dataset, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert.rule_id,
                alert.severity,
                alert.title,
                alert.detail,
                alert.timestamp.isoformat(),
                alert.username,
                alert.uid,
                alert.evidence,
                alert.status,
                dataset,
                now,
            ),
        )
        alert.id = cur.lastrowid
        ids.append(cur.lastrowid)
    conn.commit()
    return ids


def _row_to_alert(row: sqlite3.Row) -> Alert:
    alert = Alert(
        rule_id=row["rule_id"],
        severity=row["severity"],
        title=row["title"],
        detail=row["detail"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        username=row["username"],
        uid=row["uid"],
        evidence=row["evidence"] or "",
        status=row["status"],
        id=row["id"],
    )
    return alert


def list_alerts(
    conn: sqlite3.Connection,
    status: str | None = None,
    severity: str | None = None,
    dataset: str | None = None,
) -> list[Alert]:
    """List alerts, optionally filtered; newest critical first."""
    query = "SELECT * FROM alerts WHERE 1=1"
    params: list[object] = []
    if status:
        query += " AND status = ?"
        params.append(status)
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if dataset:
        query += " AND dataset = ?"
        params.append(dataset)
    query += " ORDER BY timestamp DESC"
    conn.row_factory = sqlite3.Row
    return [_row_to_alert(r) for r in conn.execute(query, params)]


def count_alerts(conn: sqlite3.Connection, dataset: str | None = None) -> dict:
    """Counts by severity and by status (optionally scoped to a dataset)."""
    where = "WHERE dataset = ?" if dataset else ""
    params = [dataset] if dataset else []
    by_severity = dict(
        conn.execute(
            f"SELECT severity, COUNT(*) FROM alerts {where} GROUP BY severity",
            params,
        ).fetchall()
    )
    by_status = dict(
        conn.execute(
            f"SELECT status, COUNT(*) FROM alerts {where} GROUP BY status",
            params,
        ).fetchall()
    )
    total = conn.execute(
        f"SELECT COUNT(*) FROM alerts {where}", params
    ).fetchone()[0]
    return {"total": total, "by_severity": by_severity, "by_status": by_status}


def set_status(conn: sqlite3.Connection, alert_id: int, status: str) -> bool:
    """Move an alert to a new triage status. Returns False on bad input/id."""
    if status not in VALID_STATUSES:
        return False
    cur = conn.execute(
        "UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)
    )
    conn.commit()
    return cur.rowcount == 1


def clear_dataset(conn: sqlite3.Connection, dataset: str) -> int:
    """Delete all alerts for a dataset (re-run support). Returns rows removed."""
    cur = conn.execute("DELETE FROM alerts WHERE dataset = ?", (dataset,))
    conn.commit()
    return cur.rowcount
