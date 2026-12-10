# Test Results

All numbers below were produced by running the commands shown, on this
machine, against the seeded synthetic datasets. No number in this file
was written before its run.

Environment: Python 3.12.3, Linux VM, virtualenv `.venv` in the repo
(`pip install -r requirements.txt`).

## 1. Test suite

Command:

```bash
.venv/bin/python -m pytest tests/ -q
```

Result: **70 passed** (0 failed). Re-run verified.

Coverage by file:

| Test file | Tests | What it covers |
|---|---|---|
| `tests/test_parser.py` | 11 | auditd line parsing, record grouping, login success/failure, PHI path matching, seeded log counts |
| `tests/test_fim.py` | 10 | SHA-256 hashing, clean/modified/added/deleted detection, baseline round-trip, seeded FIM trees |
| `tests/test_rules.py` | 21 | R1–R6 firing and boundary conditions, rule sorting, alert serialization, overnight shifts |
| `tests/test_hipaa.py` | 7 | every rule mapped, citation format (45 CFR 164), specific control mappings |
| `tests/test_alerts.py` | 7 | SQLite insert/list/count, triage status changes, dataset scoping and clearing |
| `tests/test_cli_reports.py` | 14 | report contents, CLI exit codes, FIM subcommands, triage, seed determinism |

## 2. Seeded datasets

Command:

```bash
.venv/bin/python -m src.cli seed
```

Result:

```text
normal_week.log: 206 events
incident.log: 49 events
```

`normal_week.log` composition (from `parse`): 149 file_open,
20 execve, 37 login; 169 PHI events.
`incident.log` composition: 40 file_open, 2 execve, 7 login;
41 PHI events.

FIM baseline (`data/baseline.json`): 14 files (12 synthetic PHI
records + 2 config files).

## 3. Normal week analysis

Command:

```bash
.venv/bin/python -m src.cli analyze data/normal_week.log \
    --fim-root data/fim_root --baseline data/baseline.json \
    --json-out reports/normal_week.json --md-out reports/normal_week.md
```

Result: **exit code 1** (alerts, none Critical).

```text
dataset: normal_week  events: 206
alerts: total=2 Critical=0 High=2 Medium=0 Low=0
fim: baseline=14 current=14 changes=0 (modified=0 added=0 deleted=0)
  [High] R1_AFTER_HOURS_PHI After-hours PHI access (asmith)
  [High] R1_AFTER_HOURS_PHI After-hours PHI access (asmith)
```

The 2 alerts are the seeded legitimate on-call after-hours accesses
by physician `asmith` (Dec 3, 23:10 and Dec 6, 22:40). No other rule
fired on the normal week.

## 4. Incident analysis

Command:

```bash
.venv/bin/python -m src.cli analyze data/incident.log \
    --fim-root data/fim_incident --baseline data/baseline.json \
    --json-out reports/incident.json --md-out reports/incident.md
```

Result: **exit code 2** (Critical alerts present).

```text
dataset: incident  events: 49
alerts: total=50 Critical=6 High=44 Medium=0 Low=0
fim: baseline=14 current=14 changes=3 (modified=1 added=1 deleted=1)
```

Alert breakdown by rule:

| Rule | Count | Severity |
|---|---|---|
| R1 After-hours PHI access | 40 | High |
| R2 Bulk PHI read | 1 | Critical |
| R3 Terminated-user activity | 3 | Critical |
| R4 Failed-login burst | 1 | High |
| R5 File-integrity change | 3 | 1 Critical, 2 High |
| R6 PHI export tool | 2 | 1 Critical, 1 High |
| **Total** | **50** | **6 Critical, 44 High** |

FIM changes detected: modified `phi/patients/PAT-0003/record.txt`,
deleted `phi/patients/PAT-0007/record.txt`,
added `phi/patients/UNKNOWN-export.txt`.

## 5. CLI subcommand checks

| Command | Result |
|---|---|
| `parse data/normal_week.log` | exit 0, 206 events |
| `parse data/incident.log` | exit 0, 49 events |
| `fim-check data/fim_root --baseline data/baseline.json` | exit 0, 0 changes |
| `fim-check data/fim_incident --baseline data/baseline.json` | exit 1, 3 changes |
| `fim-baseline data/fim_root --out <file>` | exit 0, 14 files |
| `analyze <missing file>` | exit 2 (error) |
| `triage --db data/alerts.db --dataset incident` | 50 alerts listed |
| `triage --alert-id 1 --set-status investigating` | exit 0, updated |
| `triage --alert-id 9999 --set-status resolved` | exit 2 (not found) |
| `report --db data/alerts.db --dataset incident` | JSON + Markdown written, 50 alerts |

## 6. Streamlit smoke test

Command:

```bash
.venv/bin/streamlit run app.py --server.port 8507 --server.headless true
curl -s -o /dev/null -w "HTTP %{http_code}\n" http://localhost:8507/
```

Result: **HTTP 200** (7,863 bytes served). No application errors in
the Streamlit server log.

## 7. Architecture diagram

Command:

```bash
.venv/bin/python scripts/make_architecture_diagram.py
```

Result: `docs/architecture.png`, 1425×896 px, 161,950 bytes —
verified readable by inspection (all boxes, labels and arrows render
inside their frames).
