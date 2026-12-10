# Known Limitations & Production Considerations

This is a readiness lab on synthetic data. The limitations below are
deliberate and documented so no one mistakes the lab for a production
control.

## What this is not

- **Not a HIPAA audit and not a compliance claim.** The HIPAA mappings
  in `src/hipaa.py` connect each detection rule to the safeguard(s) it
  helps evidence (45 CFR 164). A mapping is not an audit finding, and
  running this tool does not make any system HIPAA-compliant.
- **Not tested against real auditd output.** The parser implements the
  auditd record shapes the generator emits (`SYSCALL`, `PATH`,
  `EXECVE`, `USER_LOGIN`). Real `auditd` has more record types
  (`PROCTITLE`, `CWD`, `USER_START`, `CONFIG_CHANGE`, …) and messier
  quoting; the parser skips what it cannot parse instead of failing,
  which means real-world coverage would be partial.
- **No live feed.** The tool reads finished log files. It does not tail
  `/var/log/audit/audit.log`, does not run `ausearch`, and does not
  handle log rotation.

## Detection gaps

- **R1 is noisy by design.** After-hours access fires once per file
  open, so the incident scenario's 40 bulk reads also produce 40 R1
  alerts. In production, R1 should roll up per user per night and
  correlate with R2 rather than alerting per event.
- **Fixed thresholds, untuned.** Bulk read (>10 distinct PHI files in
  60 minutes) and failed-login burst (≥5 in 10 minutes) are constants
  chosen for the seeded data, not tuned against real traffic. A busy
  clinician's legitimate batch review could trip R2.
- **No baseline of normal behaviour per user.** Rules compare against
  static shifts and thresholds, not learned per-user patterns.
- **R6 is a heuristic.** Archive/transfer tools near PHI access are
  suspicious, not proof of exfiltration. Legitimate backup jobs would
  fire it; an allowlist of backup processes is needed in production.
- **FIM is hash-only.** It detects that content changed, not who
  changed it, and the baseline lives on the same host. A production
  FIM stores baselines off-host and alerts on baseline tampering.
- **No network context.** Source addresses are recorded from login
  records but no rule evaluates them (no impossible-travel, no
  allowlisted jump-host check).

## Operational gaps

- **Single-host, single-analyst.** The SQLite triage queue has no
  authentication, no audit trail of triage actions, and no
  multi-analyst workflow.
- **No alerting channel.** Alerts are stored and reported; nothing
  pages, emails, or forwards to a SIEM. The JSON report
  (`reports/*.json`) is the intended integration point.
- **Timestamps are UTC.** Shift checks compare event time (UTC) against
  shift hours as written in `data/users.json`. A deployment spanning
  timezones needs explicit timezone handling per user.
- **No retention policy.** The alert database grows with every run;
  old datasets are replaced on re-run, but there is no archival or
  purge job.

## What a production deployment would add

Live `auditd` ingestion (audit dispatcher plugin or `ausearch` tail),
per-user behavioural baselines, R1 roll-up and R2 correlation,
an allowlist for backup/export tooling, off-host baseline storage with
integrity protection, SIEM forwarding (JSON over syslog/HEC), RBAC and
an audit trail on the triage queue, timezone-aware shift handling,
and a tuning pass of every threshold against real traffic.
