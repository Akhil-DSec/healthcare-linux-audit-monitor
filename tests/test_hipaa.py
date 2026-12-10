"""Tests for HIPAA control mappings."""

from __future__ import annotations

import re

from src.hipaa import CONTROLS, RULE_CONTROLS, all_controls, controls_for_rule

CITATION_RE = re.compile(r"^45 CFR 164\.\d+(\([a-zA-Z0-9]+\))*$")

ALL_RULES = {
    "R1_AFTER_HOURS_PHI",
    "R2_BULK_PHI_READ",
    "R3_TERMINATED_USER",
    "R4_FAILED_LOGIN_BURST",
    "R5_FIM_CHANGE",
    "R6_PHI_EXPORT_TOOL",
}


def test_every_rule_has_at_least_one_control():
    assert set(RULE_CONTROLS) == ALL_RULES
    for rule_id, keys in RULE_CONTROLS.items():
        assert keys, rule_id
        assert controls_for_rule(rule_id)


def test_all_citations_are_45_cfr_164():
    for control in all_controls():
        assert CITATION_RE.match(control.citation), control.citation
        assert control.safeguard in ("Administrative", "Technical", "Physical")


def test_terminated_user_rule_maps_to_termination_procedures():
    cites = [c.citation for c in controls_for_rule("R3_TERMINATED_USER")]
    assert "45 CFR 164.308(a)(3)(ii)(C)" in cites


def test_fim_rule_maps_to_integrity_controls():
    cites = [c.citation for c in controls_for_rule("R5_FIM_CHANGE")]
    assert "45 CFR 164.312(c)(1)" in cites
    assert "45 CFR 164.312(c)(2)" in cites


def test_failed_login_rule_maps_to_login_monitoring():
    cites = [c.citation for c in controls_for_rule("R4_FAILED_LOGIN_BURST")]
    assert "45 CFR 164.308(a)(5)(ii)(C)" in cites


def test_unknown_rule_returns_empty_list():
    assert controls_for_rule("R99_NOPE") == []


def test_control_keys_all_resolve():
    for keys in RULE_CONTROLS.values():
        for key in keys:
            assert key in CONTROLS
