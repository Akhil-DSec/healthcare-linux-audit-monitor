"""Streamlit dashboard: audit alerts, file integrity, HIPAA control mapping.

Reads the seeded synthetic datasets (``data/normal_week.log`` and
``data/incident.log``), runs the same rules as the CLI, and presents the
alert triage queue. If ``data/alerts.db`` exists, triage statuses come from
that database; otherwise the queue is shown read-only from the live run.

Synthetic lab data only — no real hosts, no real PHI.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.alerts import count_alerts, init_db, list_alerts, set_status  # noqa: E402
from src.audit_parser import parse_log_file  # noqa: E402
from src.fim import check_baseline, load_baseline  # noqa: E402
from src.hipaa import CONTROLS, RULE_CONTROLS  # noqa: E402
from src.rules import run_all_rules  # noqa: E402
from src.cli import load_users  # noqa: E402

DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "alerts.db"

st.set_page_config(
    page_title="Healthcare Linux Audit Monitor",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Healthcare Linux Audit & File Integrity Monitor")
st.caption(
    "HIPAA Security Rule readiness lab — synthetic auditd logs, SHA-256 file "
    "integrity baselines, and PHI access monitoring. Synthetic data only; "
    "this is a monitoring lab, not a compliance audit."
)


@st.cache_data
def load_analysis():
    users = load_users()
    baseline = load_baseline(DATA_DIR / "baseline.json")
    datasets = {}
    for name, log, fim_root in (
        ("normal_week", DATA_DIR / "normal_week.log", DATA_DIR / "fim_root"),
        ("incident", DATA_DIR / "incident.log", DATA_DIR / "fim_incident"),
    ):
        events = parse_log_file(log)
        fim = check_baseline(fim_root, baseline)
        alerts = run_all_rules(events, users, fim)
        datasets[name] = {
            "events": events,
            "fim": fim,
            "alerts": alerts,
        }
    return datasets


datasets = load_analysis()
dataset_name = st.sidebar.selectbox(
    "Dataset", ["incident", "normal_week"],
    format_func=lambda d: {"incident": "Incident — Dec 8 (PHI snooping)",
                           "normal_week": "Normal week — Dec 1–7"}[d],
)
data = datasets[dataset_name]
alerts = data["alerts"]
events = data["events"]
fim = data["fim"]

# --- Headline metrics -------------------------------------------------------
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Events analyzed", len(events))
col2.metric("Alerts", len(alerts))
col3.metric("Critical", sum(1 for a in alerts if a.severity == "Critical"))
col4.metric("High", sum(1 for a in alerts if a.severity == "High"))
col5.metric("FIM changes", len(fim.changes))

# --- Tabs -------------------------------------------------------------------
tab_alerts, tab_phi, tab_fim, tab_hipaa, tab_triage = st.tabs(
    ["Alerts", "PHI access", "File integrity", "HIPAA controls", "Triage queue"]
)

with tab_alerts:
    st.subheader("Alerts by rule")
    by_rule = Counter(a.rule_id for a in alerts)
    if by_rule:
        st.bar_chart(dict(by_rule))
    else:
        st.info("No alerts for this dataset.")
    st.subheader("Alert detail")
    rows = [
        {
            "Time": a.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
            "Severity": a.severity,
            "Rule": a.rule_id,
            "Title": a.title,
            "User": a.username or "—",
            "Detail": a.detail,
            "HIPAA": ", ".join(a.hipaa_citations),
        }
        for a in alerts
    ]
    st.dataframe(rows, use_container_width=True)

with tab_phi:
    st.subheader("PHI access summary")
    phi_events = [e for e in events if e.touches_phi()]
    st.write(f"PHI events: **{len(phi_events)}** of {len(events)} total events.")
    by_user = Counter(
        e.auid for e in phi_events if e.auid is not None
    )
    users = load_users()
    st.bar_chart(
        {users[uid].username: n for uid, n in by_user.items() if uid in users}
    )
    st.subheader("Distinct PHI files touched")
    distinct = sorted({p for e in phi_events for p in e.phi_paths})
    st.write(f"{len(distinct)} distinct PHI paths.")
    st.dataframe([{"PHI path": p} for p in distinct], use_container_width=True)

with tab_fim:
    st.subheader("Baseline comparison")
    st.write(
        f"Baseline files: **{fim.baseline_files}** · "
        f"Current files: **{fim.current_files}** · "
        f"Changes: **{len(fim.changes)}**"
    )
    if fim.changes:
        st.dataframe(
            [{"Kind": c.kind, "Path": c.path} for c in fim.changes],
            use_container_width=True,
        )
    else:
        st.success("No changes vs. baseline — tree is clean.")

with tab_hipaa:
    st.subheader("HIPAA Security Rule control mapping (45 CFR 164)")
    st.caption(
        "Mappings show which safeguard each detection rule helps evidence. "
        "They are not audit findings and do not confer compliance."
    )
    rows = []
    from src.hipaa import CONTROLS

    for rule_id, control_keys in sorted(RULE_CONTROLS.items()):
        for key in control_keys:
            c = CONTROLS[key]
            rows.append(
                {
                    "Rule": rule_id,
                    "Citation": c.citation,
                    "Safeguard": c.safeguard,
                    "Control": c.name,
                }
            )
    st.dataframe(rows, use_container_width=True)

with tab_triage:
    st.subheader("Triage queue")
    if DB_PATH.exists():
        conn = init_db(DB_PATH)
        stored = list_alerts(conn, dataset=dataset_name)
        counts = count_alerts(conn, dataset_name)
        st.write(
            f"Stored alerts: **{counts['total']}** — "
            + ", ".join(f"{k}: {v}" for k, v in counts["by_status"].items())
        )
        if stored:
            alert_ids = [a.id for a in stored]
            selected = st.selectbox(
                "Select an alert",
                alert_ids,
                format_func=lambda i: next(
                    f"#{a.id} [{a.severity}] {a.title} — {a.username or 'system'} "
                    f"({a.status})"
                    for a in stored if a.id == i
                ),
            )
            new_status = st.selectbox(
                "Set status",
                ["open", "investigating", "resolved", "false_positive"],
            )
            if st.button("Update status"):
                if set_status(conn, selected, new_status):
                    st.success(f"Alert #{selected} → {new_status}")
                    st.rerun()
                else:
                    st.error("Update failed.")
        st.dataframe(
            [
                {
                    "ID": a.id,
                    "Severity": a.severity,
                    "Rule": a.rule_id,
                    "Title": a.title,
                    "User": a.username or "—",
                    "Status": a.status,
                }
                for a in stored
            ],
            use_container_width=True,
        )
    else:
        st.info(
            "No alert database yet (data/alerts.db). Run "
            "`python -m src.cli analyze data/incident.log` to create it; "
            "the live alert list is shown on the Alerts tab."
        )
