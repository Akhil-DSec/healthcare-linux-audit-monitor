"""HIPAA Security Rule control mappings (45 CFR Part 164, Subpart C).

These are *control mappings* for a readiness/monitoring lab, not an audit
finding and not a claim of HIPAA compliance or certification. Each detection
rule maps to the safeguard(s) it helps evidence, with the exact citation.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HipaaControl:
    citation: str  # e.g. "45 CFR 164.312(b)"
    safeguard: str  # Administrative | Technical | Physical
    name: str
    description: str


CONTROLS: dict[str, HipaaControl] = {
    "audit-controls": HipaaControl(
        citation="45 CFR 164.312(b)",
        safeguard="Technical",
        name="Audit Controls",
        description=(
            "Implement hardware, software, and/or procedural mechanisms that "
            "record and examine activity in information systems that contain "
            "or use ePHI."
        ),
    ),
    "access-control": HipaaControl(
        citation="45 CFR 164.312(a)(1)",
        safeguard="Technical",
        name="Access Control",
        description=(
            "Implement technical policies and procedures for electronic "
            "information systems that maintain ePHI to allow access only to "
            "those persons or software programs that have been granted "
            "access rights."
        ),
    ),
    "person-authentication": HipaaControl(
        citation="45 CFR 164.312(d)",
        safeguard="Technical",
        name="Person or Entity Authentication",
        description=(
            "Implement procedures to verify that a person or entity seeking "
            "access to ePHI is the one claimed."
        ),
    ),
    "integrity": HipaaControl(
        citation="45 CFR 164.312(c)(1)",
        safeguard="Technical",
        name="Integrity",
        description=(
            "Implement policies and procedures to protect ePHI from improper "
            "alteration or destruction."
        ),
    ),
    "integrity-mechanism": HipaaControl(
        citation="45 CFR 164.312(c)(2)",
        safeguard="Technical",
        name="Mechanism to Authenticate ePHI",
        description=(
            "Implement electronic mechanisms to corroborate that ePHI has "
            "not been altered or destroyed in an unauthorized manner."
        ),
    ),
    "activity-review": HipaaControl(
        citation="45 CFR 164.308(a)(1)(ii)(D)",
        safeguard="Administrative",
        name="Information System Activity Review",
        description=(
            "Implement procedures to regularly review records of information "
            "system activity, such as audit logs, access reports, and "
            "security incident tracking reports."
        ),
    ),
    "termination-procedures": HipaaControl(
        citation="45 CFR 164.308(a)(3)(ii)(C)",
        safeguard="Administrative",
        name="Termination Procedures",
        description=(
            "Implement procedures for terminating access to ePHI when the "
            "employment of, or other arrangement with, a workforce member ends."
        ),
    ),
    "login-monitoring": HipaaControl(
        citation="45 CFR 164.308(a)(5)(ii)(C)",
        safeguard="Administrative",
        name="Log-in Monitoring",
        description=(
            "Implement procedures for monitoring log-in attempts and "
            "reporting discrepancies."
        ),
    ),
    "transmission-security": HipaaControl(
        citation="45 CFR 164.312(e)(1)",
        safeguard="Technical",
        name="Transmission Security",
        description=(
            "Implement technical security measures to guard against "
            "unauthorized access to ePHI that is being transmitted over an "
            "electronic communications network."
        ),
    ),
}

# rule_id -> control keys
RULE_CONTROLS: dict[str, list[str]] = {
    "R1_AFTER_HOURS_PHI": ["audit-controls", "access-control", "activity-review"],
    "R2_BULK_PHI_READ": ["audit-controls", "access-control", "activity-review"],
    "R3_TERMINATED_USER": ["termination-procedures", "access-control", "audit-controls"],
    "R4_FAILED_LOGIN_BURST": ["login-monitoring", "person-authentication", "audit-controls"],
    "R5_FIM_CHANGE": ["integrity", "integrity-mechanism", "audit-controls"],
    "R6_PHI_EXPORT_TOOL": ["transmission-security", "audit-controls", "access-control"],
}


def controls_for_rule(rule_id: str) -> list[HipaaControl]:
    """HIPAA controls mapped to a detection rule (empty list if unknown)."""
    return [CONTROLS[key] for key in RULE_CONTROLS.get(rule_id, [])]


def all_controls() -> list[HipaaControl]:
    return list(CONTROLS.values())
