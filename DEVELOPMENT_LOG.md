# Development Log

## 2026-12-09 — Project build (single session)

### What was built

Healthcare Linux Audit & File Integrity Monitor for HIPAA readiness —
Python 3.12, CLI + Streamlit dashboard + SQLite, all local, synthetic
data only. Planned repo: `Akhil-DSec/healthcare-linux-audit-monitor`.

Modules (`src/`): `audit_parser.py` (auditd-style SYSCALL/PATH/EXECVE/
USER_LOGIN grouping), `fim.py` (SHA-256 baseline + modified/added/
deleted detection), `rules.py` (anomaly rules R1–R6), `hipaa.py`
(45 CFR 164 control mappings), `alerts.py` (SQLite triage queue),
`reports.py` (JSON + Markdown from one summary dict), `seed.py`
(deterministic synthetic datasets, seed 42), `cli.py` (exit codes
0/1/2). Dashboard in `app.py`.

### Bugs found while building (fixed, with tests)

1. **Failed-login burst (R4) never fired on the first incident run.**
   Cause: the parser checked for `res=success`/`res=failed` inside the
   `msg='...'` field, but the field regex captures the quoted message
   only up to its first space, so the result was never seen — login
   events parsed with `success=None`. Fix: read the `res=` value the
   field regex also surfaces as a top-level field, falling back to the
   message content. Incident run went from 49 alerts (no R4) to 50
   alerts (R4 present). Regression test: `test_login_success_and_failure`
   plus the R4 boundary tests.
2. **Architecture diagram text overflowed its boxes** (first render:
   titles and third body lines clipped at box edges). Fix: taller
   boxes (1.30 units), shorter titles, re-spaced rows; re-rendered and
   inspected visually. Final: 1425×896 px, all text inside frames.
3. **`tests/__init__.py` broke conftest imports** under pytest 9
   (package import mode). Fix: removed the file; pytest's prepend
   import mode resolves `conftest` from the tests directory.

### Verification (all real runs, see docs/TEST_RESULTS.md)

- pytest: **70 passed, 0 failed** (re-run verified).
- Normal week: 206 events → 2 alerts (both High R1, legitimate
  on-call access), FIM 0 changes, exit 1.
- Incident: 49 events → 50 alerts (6 Critical, 44 High), FIM
  3 changes (1 modified, 1 deleted, 1 added), exit 2.
- Streamlit smoke test: **HTTP 200**.
- Architecture diagram generated with matplotlib and inspected.

### Deliberate decisions

- No dashboard screenshots: the diagram is generated, not a capture.
- No career-prep files (INTERVIEW_PREP.md / RESUME.md / LINKEDIN.md)
  in the repo — none were created.
- No invented metrics: every number in README/docs comes from the
  runs recorded in `docs/TEST_RESULTS.md`.
- No HIPAA compliance claim anywhere; mappings are labelled as
  control mappings for a readiness lab.
- R1 fires per file open (noisy by design) — documented in
  `docs/LIMITATIONS.md` as the first production fix, not hidden.
