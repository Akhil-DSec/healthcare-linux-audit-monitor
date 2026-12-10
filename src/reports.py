"""JSON and Markdown reports for an analysis run."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .fim import FIMResult
from .hipaa import controls_for_rule
from .rules import Alert


def build_summary(
    alerts: list[Alert],
    events_count: int,
    dataset: str,
    fim_result: FIMResult | None = None,
) -> dict:
    """Structured summary dict shared by the JSON and Markdown reports."""
    by_severity = dict(Counter(a.severity for a in alerts))
    by_rule = dict(Counter(a.rule_id for a in alerts))
    summary: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset,
        "events_analyzed": events_count,
        "alerts_total": len(alerts),
        "alerts_by_severity": by_severity,
        "alerts_by_rule": by_rule,
        "critical_alerts": sum(1 for a in alerts if a.severity == "Critical"),
        "alerts": [a.to_dict() for a in alerts],
    }
    if fim_result is not None:
        summary["fim"] = {
            "root": fim_result.root,
            "baseline_files": fim_result.baseline_files,
            "current_files": fim_result.current_files,
            "changes": [
                {"kind": c.kind, "path": c.path} for c in fim_result.changes
            ],
        }
    return summary


def write_json_report(summary: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return path


def render_markdown_report(summary: dict) -> str:
    """Render the summary dict as a Markdown report."""
    lines = [
        "# Healthcare Linux Audit & File Integrity Report",
        "",
        f"- **Dataset:** {summary['dataset']}",
        f"- **Generated:** {summary['generated_at']}",
        f"- **Events analyzed:** {summary['events_analyzed']}",
        f"- **Alerts:** {summary['alerts_total']} "
        f"({summary['critical_alerts']} Critical)",
        "",
        "## Alerts by severity",
        "",
    ]
    for sev, count in sorted(summary["alerts_by_severity"].items()):
        lines.append(f"- {sev}: {count}")
    lines += ["", "## Alerts by rule", ""]
    for rule, count in sorted(summary["alerts_by_rule"].items()):
        controls = controls_for_rule(rule)
        cites = ", ".join(c.citation for c in controls) or "—"
        lines.append(f"- {rule}: {count} — {cites}")
    lines += ["", "## Alerts", ""]
    if not summary["alerts"]:
        lines.append("No alerts.")
    for alert in summary["alerts"]:
        lines.append(
            f"### [{alert['severity']}] {alert['title']} "
            f"({alert['rule_id']})"
        )
        lines.append("")
        lines.append(f"- Time: {alert['timestamp']}")
        lines.append(f"- User: {alert['username'] or 'unknown'}")
        lines.append(f"- Detail: {alert['detail']}")
        if alert["evidence"]:
            lines.append(f"- Evidence: `{alert['evidence']}`")
        if alert["hipaa_citations"]:
            lines.append(
                "- HIPAA: " + ", ".join(alert["hipaa_citations"])
            )
        lines.append("")
    if "fim" in summary:
        fim = summary["fim"]
        lines += [
            "## File integrity",
            "",
            f"- Baseline files: {fim['baseline_files']}",
            f"- Current files: {fim['current_files']}",
            f"- Changes: {len(fim['changes'])}",
            "",
        ]
        for change in fim["changes"]:
            lines.append(f"- {change['kind']}: `{change['path']}`")
        lines.append("")
    lines += [
        "_Synthetic lab data only. Control mappings are not an audit and "
        "this tool does not confer HIPAA compliance._",
        "",
    ]
    return "\n".join(lines)


def write_markdown_report(summary: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown_report(summary), encoding="utf-8")
    return path
