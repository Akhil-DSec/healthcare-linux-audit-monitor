"""Anomaly detection rules over parsed audit events and FIM results.

Rules (each emits :class:`Alert` objects):

* R1 AFTER_HOURS_PHI — PHI access outside the user's assigned shift.
* R2 BULK_PHI_READ — more than ``bulk_threshold`` distinct PHI files read
  by one user inside a 60-minute window.
* R3 TERMINATED_USER — any activity by a user whose status is terminated.
* R4 FAILED_LOGIN_BURST — ``failed_login_threshold`` or more failed logins
  by one user inside a 10-minute window.
* R5 FIM_CHANGE — a file integrity change vs. the baseline (from fim.py).
* R6 PHI_EXPORT_TOOL — an archive/transfer tool (tar, zip, scp, rsync,
  curl, wget) executed by a user who accessed PHI in the previous hour,
  or with a PHI path in its arguments.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone

from .audit_parser import Event, is_phi_path
from .fim import FIMResult
from .hipaa import controls_for_rule

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Tools whose execution near PHI access looks like an export/exfiltration.
EXPORT_TOOLS = {"tar", "zip", "scp", "rsync", "curl", "wget", "sftp", "nc"}

BULK_THRESHOLD = 10          # distinct PHI files in 60 minutes
BULK_WINDOW = timedelta(minutes=60)
FAILED_LOGIN_THRESHOLD = 5   # failed logins in 10 minutes
FAILED_LOGIN_WINDOW = timedelta(minutes=10)
EXPORT_LOOKBACK = timedelta(minutes=60)


@dataclass
class User:
    uid: int
    username: str
    role: str
    status: str  # active | terminated
    shift_start: str = "07:00"
    shift_end: str = "19:00"
    terminated_on: str | None = None
    on_call: bool = False

    def shift_contains(self, moment: datetime) -> bool:
        """True when *moment* (UTC) falls inside the user's shift window."""
        start = time.fromisoformat(self.shift_start)
        end = time.fromisoformat(self.shift_end)
        t = moment.time()
        if start <= end:
            return start <= t < end
        return t >= start or t < end  # overnight shift

    @classmethod
    def from_dict(cls, uid: int, data: dict) -> "User":
        return cls(
            uid=uid,
            username=data["username"],
            role=data.get("role", ""),
            status=data.get("status", "active"),
            shift_start=data.get("shift_start", "07:00"),
            shift_end=data.get("shift_end", "19:00"),
            terminated_on=data.get("terminated_on"),
            on_call=bool(data.get("on_call", False)),
        )


@dataclass
class Alert:
    rule_id: str
    severity: str  # Critical | High | Medium | Low
    title: str
    detail: str
    timestamp: datetime
    username: str | None = None
    uid: int | None = None
    evidence: str = ""
    status: str = "open"  # open | investigating | resolved | false_positive
    id: int | None = None

    @property
    def hipaa_citations(self) -> list[str]:
        return [c.citation for c in controls_for_rule(self.rule_id)]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "timestamp": self.timestamp.isoformat(),
            "username": self.username,
            "uid": self.uid,
            "evidence": self.evidence,
            "status": self.status,
            "hipaa_citations": self.hipaa_citations,
        }


def _user_label(users: dict[int, User], uid: int | None) -> str:
    if uid is not None and uid in users:
        return users[uid].username
    return f"uid={uid}"


def rule_after_hours(events: list[Event], users: dict[int, User]) -> list[Alert]:
    """R1: PHI access outside the user's assigned shift hours."""
    alerts: list[Alert] = []
    for ev in events:
        if ev.event_type != "file_open" or not ev.touches_phi():
            continue
        user = users.get(ev.auid or -1)
        if user is None or user.shift_contains(ev.timestamp):
            continue
        alerts.append(
            Alert(
                rule_id="R1_AFTER_HOURS_PHI",
                severity="High",
                title="After-hours PHI access",
                detail=(
                    f"{user.username} ({user.role}) accessed PHI outside "
                    f"assigned shift {user.shift_start}-{user.shift_end}."
                ),
                timestamp=ev.timestamp,
                username=user.username,
                uid=ev.auid,
                evidence=", ".join(ev.phi_paths[:3]) or ev.exe or "",
            )
        )
    return alerts


def rule_bulk_read(
    events: list[Event],
    users: dict[int, User],
    threshold: int = BULK_THRESHOLD,
) -> list[Alert]:
    """R2: one user reading many distinct PHI files inside 60 minutes."""
    alerts: list[Alert] = []
    by_user: dict[int, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "file_open" and ev.touches_phi() and ev.auid is not None:
            by_user[ev.auid].append(ev)
    for uid, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        worst_count = 0
        worst_start: datetime | None = None
        for i, ev in enumerate(evs):
            window_end = ev.timestamp + BULK_WINDOW
            seen: set[str] = set()
            for later in evs[i:]:
                if later.timestamp > window_end:
                    break
                seen.update(later.phi_paths)
            if len(seen) > worst_count:
                worst_count = len(seen)
                worst_start = ev.timestamp
        if worst_count > threshold:
            user = users.get(uid)
            alerts.append(
                Alert(
                    rule_id="R2_BULK_PHI_READ",
                    severity="Critical",
                    title="Bulk PHI read",
                    detail=(
                        f"{_user_label(users, uid)} read {worst_count} distinct "
                        f"PHI files within 60 minutes (threshold {threshold})."
                    ),
                    timestamp=worst_start or evs[0].timestamp,
                    username=user.username if user else None,
                    uid=uid,
                    evidence=f"{worst_count} distinct PHI files in 60 min",
                )
            )
    return alerts


def rule_terminated_user(events: list[Event], users: dict[int, User]) -> list[Alert]:
    """R3: any activity by a terminated workforce member, grouped by day/type."""
    grouped: dict[tuple[int, str, str], list[Event]] = defaultdict(list)
    for ev in events:
        if ev.auid is None:
            continue
        user = users.get(ev.auid)
        if user is None or user.status != "terminated":
            continue
        key = (ev.auid, ev.timestamp.date().isoformat(), ev.event_type)
        grouped[key].append(ev)
    alerts: list[Alert] = []
    for (uid, day, etype), evs in sorted(grouped.items()):
        user = users[uid]
        evs.sort(key=lambda e: e.timestamp)
        alerts.append(
            Alert(
                rule_id="R3_TERMINATED_USER",
                severity="Critical",
                title="Terminated user activity",
                detail=(
                    f"{user.username} (terminated {user.terminated_on}) "
                    f"performed {len(evs)} {etype} event(s) on {day}."
                ),
                timestamp=evs[0].timestamp,
                username=user.username,
                uid=uid,
                evidence=", ".join(
                    sorted({p for e in evs for p in e.phi_paths})[:3]
                )
                or evs[0].exe
                or "",
            )
        )
    return alerts


def rule_failed_login_burst(
    events: list[Event],
    users: dict[int, User],
    threshold: int = FAILED_LOGIN_THRESHOLD,
) -> list[Alert]:
    """R4: >= threshold failed logins by one user inside 10 minutes."""
    alerts: list[Alert] = []
    by_user: dict[int, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "login" and ev.success is False and ev.auid is not None:
            by_user[ev.auid].append(ev)
    for uid, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        for i, ev in enumerate(evs):
            window_end = ev.timestamp + FAILED_LOGIN_WINDOW
            count = sum(1 for later in evs[i:] if later.timestamp <= window_end)
            if count >= threshold:
                alerts.append(
                    Alert(
                        rule_id="R4_FAILED_LOGIN_BURST",
                        severity="High",
                        title="Failed login burst",
                        detail=(
                            f"{_user_label(users, uid)} had {count} failed "
                            f"logins within 10 minutes (threshold {threshold})."
                        ),
                        timestamp=ev.timestamp,
                        username=users[uid].username if uid in users else None,
                        uid=uid,
                        evidence=f"{count} failed logins in 10 min from "
                        f"{ev.source_addr or 'unknown host'}",
                    )
                )
                break  # one alert per user per burst window
    return alerts


def rule_fim_change(result: FIMResult, phi_root: str = "/srv/phi") -> list[Alert]:
    """R5: file integrity changes vs. the baseline."""
    alerts: list[Alert] = []
    now = datetime.now(timezone.utc)
    for change in result.changes:
        is_phi = change.path.startswith("phi/") or "phi" in change.path.split("/")
        if change.kind == "modified" and is_phi:
            severity, title = "Critical", "PHI file modified"
            detail = f"PHI file {change.path} hash differs from baseline."
        elif change.kind == "modified":
            severity, title = "High", "Monitored file modified"
            detail = f"Monitored file {change.path} hash differs from baseline."
        elif change.kind == "deleted" and is_phi:
            severity, title = "High", "PHI file deleted"
            detail = f"PHI file {change.path} present in baseline is missing."
        elif change.kind == "deleted":
            severity, title = "High", "Monitored file deleted"
            detail = f"Monitored file {change.path} present in baseline is missing."
        else:  # added
            severity, title = "High", "Unknown file added"
            detail = f"Untracked file {change.path} appeared in monitored tree."
        alerts.append(
            Alert(
                rule_id="R5_FIM_CHANGE",
                severity=severity,
                title=title,
                detail=detail,
                timestamp=now,
                evidence=f"{change.kind}: {change.path}",
            )
        )
    return alerts


def rule_export_tool(events: list[Event], users: dict[int, User]) -> list[Alert]:
    """R6: archive/transfer tool run near PHI access, or with a PHI argument."""
    alerts: list[Alert] = []
    phi_access: dict[int, list[datetime]] = defaultdict(list)
    for ev in events:
        if ev.event_type == "file_open" and ev.touches_phi() and ev.auid is not None:
            phi_access[ev.auid].append(ev.timestamp)
    for ev in events:
        if ev.event_type != "execve" or not ev.argv:
            continue
        tool = (ev.argv[0] or "").rsplit("/", 1)[-1]
        if tool not in EXPORT_TOOLS:
            continue
        has_phi_arg = any(is_phi_path(a) for a in ev.argv)
        recent_phi = False
        if ev.auid is not None:
            recent_phi = any(
                ev.timestamp - EXPORT_LOOKBACK <= t <= ev.timestamp
                for t in phi_access.get(ev.auid, [])
            )
        if not (has_phi_arg or recent_phi):
            continue
        severity = "Critical" if has_phi_arg else "High"
        alerts.append(
            Alert(
                rule_id="R6_PHI_EXPORT_TOOL",
                severity=severity,
                title="PHI export tool executed",
                detail=(
                    f"{_user_label(users, ev.auid)} ran "
                    f"'{' '.join(ev.argv)}'"
                    + (
                        " with a PHI path argument."
                        if has_phi_arg
                        else " within 60 minutes of accessing PHI."
                    )
                ),
                timestamp=ev.timestamp,
                username=users[ev.auid].username if ev.auid in users else None,
                uid=ev.auid,
                evidence=" ".join(ev.argv),
            )
        )
    return alerts


def run_all_rules(
    events: list[Event],
    users: dict[int, User],
    fim_result: FIMResult | None = None,
) -> list[Alert]:
    """Run every rule and return alerts sorted by severity then time."""
    alerts: list[Alert] = []
    alerts += rule_after_hours(events, users)
    alerts += rule_bulk_read(events, users)
    alerts += rule_terminated_user(events, users)
    alerts += rule_failed_login_burst(events, users)
    if fim_result is not None:
        alerts += rule_fim_change(fim_result)
    alerts += rule_export_tool(events, users)
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.timestamp))
    return alerts
