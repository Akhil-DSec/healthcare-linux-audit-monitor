# Healthcare Linux Audit & File Integrity Report

- **Dataset:** normal_week
- **Generated:** 2026-12-09T20:11:13.405331+00:00
- **Events analyzed:** 206
- **Alerts:** 2 (0 Critical)

## Alerts by severity

- High: 2

## Alerts by rule

- R1_AFTER_HOURS_PHI: 2 — 45 CFR 164.312(b), 45 CFR 164.312(a)(1), 45 CFR 164.308(a)(1)(ii)(D)

## Alerts

### [High] After-hours PHI access (R1_AFTER_HOURS_PHI)

- Time: 2026-12-03T23:10:00+00:00
- User: asmith
- Detail: asmith (Physician) accessed PHI outside assigned shift 08:00-18:00.
- Evidence: `/srv/phi/patients/PAT-0004/record.txt`
- HIPAA: 45 CFR 164.312(b), 45 CFR 164.312(a)(1), 45 CFR 164.308(a)(1)(ii)(D)

### [High] After-hours PHI access (R1_AFTER_HOURS_PHI)

- Time: 2026-12-06T22:40:00+00:00
- User: asmith
- Detail: asmith (Physician) accessed PHI outside assigned shift 08:00-18:00.
- Evidence: `/srv/phi/patients/PAT-0011/record.txt`
- HIPAA: 45 CFR 164.312(b), 45 CFR 164.312(a)(1), 45 CFR 164.308(a)(1)(ii)(D)

## File integrity

- Baseline files: 14
- Current files: 14
- Changes: 0


_Synthetic lab data only. Control mappings are not an audit and this tool does not confer HIPAA compliance._
