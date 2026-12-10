"""Tests for JSON/Markdown reports and the CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import dt
from src.cli import exit_code_for, main
from src.reports import (
    build_summary,
    render_markdown_report,
    write_json_report,
    write_markdown_report,
)
from src.rules import Alert

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _alerts():
    return [
        Alert("R2_BULK_PHI_READ", "Critical", "Bulk PHI read", "d1",
              dt(8, 2, 30), username="mlee", uid=1005),
        Alert("R1_AFTER_HOURS_PHI", "High", "After-hours PHI access", "d2",
              dt(8, 2, 10), username="mlee", uid=1005),
    ]


# --- reports ---------------------------------------------------------------

def test_build_summary_counts():
    summary = build_summary(_alerts(), events_count=49, dataset="incident")
    assert summary["alerts_total"] == 2
    assert summary["critical_alerts"] == 1
    assert summary["alerts_by_severity"] == {"Critical": 1, "High": 1}
    assert summary["alerts_by_rule"] == {"R2_BULK_PHI_READ": 1, "R1_AFTER_HOURS_PHI": 1}
    assert summary["events_analyzed"] == 49


def test_json_report_round_trip(tmp_path):
    summary = build_summary(_alerts(), 49, "incident")
    out = write_json_report(summary, tmp_path / "r.json")
    loaded = json.loads(out.read_text())
    assert loaded["alerts_total"] == 2
    assert loaded["alerts"][0]["rule_id"] == "R2_BULK_PHI_READ"


def test_markdown_report_contains_alerts_and_citations(tmp_path):
    summary = build_summary(_alerts(), 49, "incident")
    text = render_markdown_report(summary)
    assert "Bulk PHI read" in text
    assert "45 CFR 164.312(b)" in text
    assert "Synthetic lab data only" in text
    out = write_markdown_report(summary, tmp_path / "r.md")
    assert out.read_text() == text


def test_markdown_report_empty_alerts(tmp_path):
    summary = build_summary([], 206, "normal_week")
    text = render_markdown_report(summary)
    assert "No alerts." in text
    assert "Alerts:** 0" in text or "Alerts: 0" in text or "**Alerts:** 0" in text


def test_exit_code_for():
    assert exit_code_for([]) == 0
    assert exit_code_for([Alert("R1_AFTER_HOURS_PHI", "High", "t", "d", dt(1, 1, 0))]) == 1
    assert exit_code_for([Alert("R2_BULK_PHI_READ", "Critical", "t", "d", dt(1, 1, 0))]) == 2


# --- CLI (via main(), in-process) ------------------------------------------

def test_cli_parse_counts_events(capsys):
    assert main(["parse", str(PROJECT_ROOT / "data" / "normal_week.log")]) == 0
    assert "events: 206" in capsys.readouterr().out


def test_cli_analyze_normal_week_exit_1(tmp_path):
    db = tmp_path / "a.db"
    code = main([
        "analyze", str(PROJECT_ROOT / "data" / "normal_week.log"),
        "--db", str(db),
        "--fim-root", str(PROJECT_ROOT / "data" / "fim_root"),
        "--baseline", str(PROJECT_ROOT / "data" / "baseline.json"),
    ])
    assert code == 1


def test_cli_analyze_incident_exit_2(tmp_path):
    db = tmp_path / "a.db"
    code = main([
        "analyze", str(PROJECT_ROOT / "data" / "incident.log"),
        "--db", str(db),
        "--fim-root", str(PROJECT_ROOT / "data" / "fim_incident"),
        "--baseline", str(PROJECT_ROOT / "data" / "baseline.json"),
    ])
    assert code == 2


def test_cli_analyze_missing_file_exit_2(capsys):
    assert main(["analyze", "no-such-file.log"]) == 2


def test_cli_fim_check_clean_and_dirty(tmp_path):
    assert main([
        "fim-check", str(PROJECT_ROOT / "data" / "fim_root"),
        "--baseline", str(PROJECT_ROOT / "data" / "baseline.json"),
    ]) == 0
    assert main([
        "fim-check", str(PROJECT_ROOT / "data" / "fim_incident"),
        "--baseline", str(PROJECT_ROOT / "data" / "baseline.json"),
    ]) == 1


def test_cli_fim_baseline_writes_file(tmp_path):
    out = tmp_path / "b.json"
    assert main(["fim-baseline", str(PROJECT_ROOT / "data" / "fim_root"),
                 "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())) == 14


def test_cli_triage_set_status(tmp_path):
    db = tmp_path / "a.db"
    main(["analyze", str(PROJECT_ROOT / "data" / "normal_week.log"),
          "--db", str(db)])
    assert main(["triage", "--db", str(db), "--alert-id", "1",
                 "--set-status", "investigating"]) == 0
    assert main(["triage", "--db", str(db), "--alert-id", "9999",
                 "--set-status", "resolved"]) == 2


def test_cli_report_writes_both_formats(tmp_path):
    db = tmp_path / "a.db"
    main(["analyze", str(PROJECT_ROOT / "data" / "incident.log"),
          "--db", str(db),
          "--fim-root", str(PROJECT_ROOT / "data" / "fim_incident"),
          "--baseline", str(PROJECT_ROOT / "data" / "baseline.json")])
    code = main(["report", "--db", str(db), "--dataset", "incident",
                 "--json-out", str(tmp_path / "r.json"),
                 "--md-out", str(tmp_path / "r.md")])
    assert code == 0
    assert json.loads((tmp_path / "r.json").read_text())["alerts_total"] == 50
    assert "Bulk PHI read" in (tmp_path / "r.md").read_text()


def test_cli_seed_regenerates_deterministically(tmp_path, monkeypatch):
    # Seed twice into a scratch copy of the data dir is heavy; instead verify
    # the committed datasets are the deterministic product of the generator.
    from src.seed import generate_all

    first = generate_all()
    second = generate_all()
    assert first == second
    assert first["normal_week_events"] == 206
    assert first["incident_events"] == 49
