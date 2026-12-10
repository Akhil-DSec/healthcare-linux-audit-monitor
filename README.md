# Healthcare Linux Audit & File Integrity Monitor

A Linux audit-log and file-integrity monitoring lab for HIPAA Security Rule
readiness. It parses auditd-style logs, watches a synthetic PHI directory
with SHA-256 baselines, and raises alerts mapped to HIPAA Security Rule
controls (45 CFR 164) — over fully synthetic data, on a single Linux host.

> **Scope note:** this is a monitoring and readiness lab on synthetic data.
> It is not a HIPAA audit, it does not confer HIPAA compliance, and it makes
> no claim about any real system. All users, patients, files, hosts and
> timestamps are invented. The tool never touches a production host, never
> scans a network, and stores no real credentials or PHI.

## Verified results

Every number below comes from a real run of this code on the seeded
datasets (see [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) for the full
record — nothing here is written before running).

| Dataset | Events | Alerts | Critical | High | FIM changes | CLI exit |
|---|---|---|---|---|---|---|
| Normal week (Dec 1–7, 2026) | 206 | 2 | 0 | 2 | 0 | 1 |
| Incident (Dec 8, 2026) | 49 | 50 | 6 | 44 | 3 | 2 |

Incident alert breakdown by rule: R1 after-hours PHI access ×40,
R2 bulk PHI read ×1, R3 terminated-user activity ×3,
R4 failed-login burst ×1, R5 file-integrity change ×3,
R6 PHI export tool ×2.

Test suite: **70 pytest tests, 70 passing.** Streamlit dashboard smoke
test: **HTTP 200**.

## Dashboard & Architecture

![Architecture diagram](docs/architecture.png)

The pipeline has four stages:

1. **Ingest** — `src/audit_parser.py` groups auditd-style `SYSCALL` /
   `PATH` / `EXECVE` / `USER_LOGIN` records into events; `src/fim.py`
   hashes the monitored tree (SHA-256) against a stored baseline.
2. **Detect** — `src/rules.py` runs six rules (R1–R6) over events,
   user shifts/termination status, and FIM results.
3. **Map** — `src/hipaa.py` attaches the 45 CFR 164 citation(s) each
   rule helps evidence.
4. **Act** — alerts land in a SQLite triage queue (`data/alerts.db`),
   JSON/Markdown reports are written to `reports/`, and the same data
   is served by the CLI and the Streamlit dashboard (`app.py`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component
detail and the data-flow decisions.

## Detection rules

| Rule | What it detects | Severity | HIPAA controls |
|---|---|---|---|
| R1 After-hours PHI access | PHI file opened outside the user's assigned shift | High | 164.312(b), 164.312(a)(1), 164.308(a)(1)(ii)(D) |
| R2 Bulk PHI read | >10 distinct PHI files read by one user in 60 min | Critical | 164.312(b), 164.312(a)(1), 164.308(a)(1)(ii)(D) |
| R3 Terminated-user activity | Any activity by a terminated workforce member | Critical | 164.308(a)(3)(ii)(C), 164.312(a)(1), 164.312(b) |
| R4 Failed-login burst | ≥5 failed logins by one user in 10 min | High | 164.308(a)(5)(ii)(C), 164.312(d), 164.312(b) |
| R5 File-integrity change | Baseline hash mismatch, added or deleted file | Critical (PHI modified) / High | 164.312(c)(1), 164.312(c)(2), 164.312(b) |
| R6 PHI export tool | Archive/transfer tool run with a PHI argument or within 60 min of PHI access | Critical (PHI arg) / High | 164.312(e)(1), 164.312(b), 164.312(a)(1) |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Regenerate the synthetic datasets (seeded, deterministic)
python -m src.cli seed

# Analyze the normal week and the incident scenario
python -m src.cli analyze data/normal_week.log \
    --fim-root data/fim_root --baseline data/baseline.json \
    --json-out reports/normal_week.json --md-out reports/normal_week.md
# exit 1 — 2 High alerts (legitimate on-call after-hours access)

python -m src.cli analyze data/incident.log \
    --fim-root data/fim_incident --baseline data/baseline.json \
    --json-out reports/incident.json --md-out reports/incident.md
# exit 2 — 50 alerts, 6 Critical

# Triage
python -m src.cli triage --db data/alerts.db --dataset incident
python -m src.cli triage --db data/alerts.db --alert-id 1 --set-status investigating

# Dashboard
streamlit run app.py
```

CLI exit codes: `0` no alerts, `1` alerts but none Critical,
`2` Critical alert(s) or an operational error.

Full setup instructions: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Project layout

```
├── app.py                  # Streamlit dashboard
├── src/
│   ├── audit_parser.py     # auditd-style log parsing
│   ├── fim.py              # SHA-256 baseline + change detection
│   ├── rules.py            # anomaly rules R1–R6
│   ├── hipaa.py            # 45 CFR 164 control mappings
│   ├── alerts.py           # SQLite triage queue
│   ├── reports.py          # JSON + Markdown reports
│   ├── seed.py             # synthetic dataset generator
│   └── cli.py              # CLI (exit codes 0/1/2)
├── data/                   # seeded synthetic datasets + FIM trees
├── reports/                # generated JSON/Markdown reports
├── tests/                  # 70 pytest tests
├── docs/                   # architecture, install, limitations, test results
└── scripts/
    └── make_architecture_diagram.py
```

## Known Limitations & Production Considerations

This lab is deliberately small and synthetic. The honest gaps:

- **Synthetic data only.** The logs, users, PHI paths and FIM trees are
  generated by `src/seed.py`. Nothing here has observed a real host.
- **No live auditd feed.** The parser reads finished log files; it does
  not tail `/var/log/audit/audit.log` or run `ausearch`. Pointing it at
  real auditd output is the next step, not a current capability.
- **Noisy R1 by design.** After-hours access fires once per file open,
  so one bulk incident produces 40 R1 alerts alongside the single R2.
  A production deployment should roll R1 up per user per night.
- **Fixed thresholds.** Bulk-read (>10 files / 60 min) and login-burst
  (≥5 / 10 min) thresholds are constants, not tuned against real traffic.
- **Single-host, single-user tool.** SQLite triage has no
  authentication, no audit trail of triage actions, and no
  multi-analyst workflow.
- **FIM is hash-only.** It detects content change, not who changed a
  file, and it cannot protect the baseline itself if the host is
  compromised — a production FIM stores baselines off-host.
- **No alerting channel.** Alerts are stored and reported; nothing
  pages, emails, or forwards to a SIEM. The JSON report is the
  integration point for that.

Full detail: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Contact

- Author: Akhil Reddy Bade
- Email: akhil.cyg@gmail.com
- License: MIT — see [LICENSE](LICENSE)
