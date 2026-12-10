"""Healthcare Linux Audit & File Integrity Monitor for HIPAA readiness.

Synthetic-data lab: parses auditd-style logs, monitors file integrity with
SHA-256 baselines, watches synthetic PHI-directory access, and raises alerts
mapped to HIPAA Security Rule controls (45 CFR 164). No real hosts, no real
credentials, no production claims.
"""

__version__ = "1.0.0"
