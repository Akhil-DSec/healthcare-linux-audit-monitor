# Architecture

![Architecture diagram](architecture.png)

## Components

### `src/audit_parser.py` — auditd-style log parsing

Parses one auditd record per line (`type=SYSCALL`, `type=PATH`,
`type=EXECVE`, `type=USER_LOGIN` / `USER_LOGOUT`) and groups records
sharing one `msg=audit(<epoch>.<ms>:<serial>)` id into a single `Event`.
A SYSCALL record carries the actor (`auid`, `uid`), the program (`exe`,
`comm`), the syscall number and the success flag; PATH records carry the
filenames touched; EXECVE carries argv; USER_LOGIN carries the result and
source address. Event types are derived from the syscall number
(`open`/`openat` → `file_open`, `execve` → `execve`) or the record type
(`login`/`logout`).

Design choice: the parser is strict about the auditd line shape and
silently skips blank or unparseable lines, so a corrupted line cannot
crash a run — it is simply absent from the event stream. That trade-off
is documented, and the CLI `parse` subcommand reports the event count
so a shortfall is visible.

### `src/fim.py` — SHA-256 file integrity monitoring

`scan_tree` walks a monitored root and hashes every regular file with
SHA-256. `build_baseline`/`save_baseline` persist the
`relative-path → digest` map as JSON; `check_baseline` diffs the live
tree against it and reports `modified`, `added` and `deleted` files.
The monitored tree in this lab (`data/fim_root/`, 14 files) holds
synthetic PHI records under `phi/` and config files under `config/`.

### `src/rules.py` — detection rules R1–R6

Pure functions over `(events, users, fim_result)` returning `Alert`
objects, sorted Critical-first. Each rule is independently testable and
carries its own threshold constants at the top of the module:

- **R1** after-hours: PHI `file_open` outside the user's shift window
  (overnight shifts handled).
- **R2** bulk read: sliding 60-minute window; fires once per user with
  the worst distinct-PHI-file count above 10.
- **R3** terminated user: grouped by (user, day, event type) so one
  incident night yields a handful of alerts, not one per event.
- **R4** failed-login burst: ≥5 failed logins per user in 10 minutes,
  one alert per burst.
- **R5** FIM change: one alert per changed file; a modified PHI file is
  Critical, other changes High.
- **R6** export tool: `tar`/`zip`/`scp`/`rsync`/`curl`/`wget`/`sftp`/`nc`
  executed with a PHI path argument (Critical) or within 60 minutes of
  PHI access by the same user (High).

### `src/hipaa.py` — control mappings

A static map from rule id to HIPAA Security Rule controls, each with
its exact 45 CFR 164 citation, safeguard category and the control
description. These are mappings that help evidence a safeguard during
activity review — not audit findings and not a compliance claim.

### `src/alerts.py` — SQLite triage queue

One row per alert in `data/alerts.db`: rule, severity, title, detail,
timestamp, user, evidence, dataset, and triage status
(`open` → `investigating` → `resolved` / `false_positive`). Re-running
`analyze` for a dataset replaces that dataset's rows, so the queue
never double-counts a re-run.

### `src/reports.py` — JSON and Markdown reports

`build_summary` produces one dict (counts by severity and rule, the
full alert list with citations, FIM summary) rendered identically to
JSON and Markdown, so the two report formats can never disagree.

### `src/seed.py` — synthetic data generator

Deterministic (`random.Random(42)`). Emits `data/users.json` (6 users,
1 terminated 2026-11-28), `data/normal_week.log` (Dec 1–7, 2026:
routine in-shift work, two legitimate on-call after-hours accesses),
`data/incident.log` (Dec 8, 2026: terminated-user login burst, 40
distinct PHI files in under an hour, `tar` archive + `scp` transfer),
the clean FIM tree, the post-incident FIM tree (1 modified, 1 deleted,
1 added), and `data/baseline.json`.

### `src/cli.py` — CLI

Subcommands: `parse`, `analyze`, `fim-baseline`, `fim-check`,
`report`, `triage`, `seed`. Exit codes: `0` no alerts, `1` alerts
with none Critical, `2` Critical alert(s) or an operational error
(missing file, bad baseline, bad arguments).

### `app.py` — Streamlit dashboard

Loads the same analysis the CLI runs (cached), with tabs for alerts,
PHI access, file integrity, the HIPAA control map, and the SQLite
triage queue (status updates write back to `data/alerts.db` when it
exists).

## Data flow

```
synthetic auditd logs ──┐
monitored file tree ────┤
user directory ─────────┤
                        ▼
              parser + SHA-256 FIM
                        ▼
              rules engine (R1–R6)
                        ▼
        ┌───────────────┼───────────────┐
        ▼               ▼               ▼
  SQLite triage   JSON/MD reports   CLI + dashboard
```

## Invariants the tests enforce

- Parser: one SYSCALL + its PATH records = one event; login
  success/failure is read from the auditd `res=` field.
- Rules: thresholds are boundary-tested (exactly 10 files does not
  fire R2; 4 failed logins do not fire R4).
- FIM: clean tree is clean; each change kind is detected separately.
- CLI: normal week exits 1, incident exits 2, missing file exits 2.
- Reports: JSON and Markdown are rendered from the same summary dict.
