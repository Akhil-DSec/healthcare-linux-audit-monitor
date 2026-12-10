"""Command-line interface.

Exit codes
----------
* ``0`` — clean run, no alerts.
* ``1`` — alerts found, none Critical.
* ``2`` — Critical alert(s) found, or an operational error (bad path, bad
  baseline, bad arguments).

Subcommands
-----------
* ``parse LOG`` — parse a log and print event counts.
* ``analyze LOG`` — run all rules, store alerts in SQLite, write reports.
* ``fim-baseline ROOT`` — write a SHA-256 baseline JSON.
* ``fim-check ROOT --baseline FILE`` — compare a tree to a baseline.
* ``report --db DB`` — render JSON/Markdown reports from stored alerts.
* ``triage --db DB`` — list alerts or change a triage status.
* ``seed`` — regenerate the synthetic datasets under ``data/``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src import __version__  # noqa: E402
from src.alerts import clear_dataset, count_alerts, init_db, insert_alerts, list_alerts, set_status  # noqa: E402
from src.audit_parser import parse_log_file  # noqa: E402
from src.fim import build_baseline, check_baseline, load_baseline, save_baseline  # noqa: E402
from src.reports import build_summary, write_json_report, write_markdown_report  # noqa: E402
from src.rules import Alert, User, run_all_rules  # noqa: E402


def load_users(path: str | Path | None = None) -> dict[int, User]:
    path = Path(path) if path else PROJECT_ROOT / "data" / "users.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {int(uid): User.from_dict(int(uid), data) for uid, data in raw.items()}


def exit_code_for(alerts: list[Alert]) -> int:
    if any(a.severity == "Critical" for a in alerts):
        return 2
    if alerts:
        return 1
    return 0


def _fmt_counts(counts: dict) -> str:
    sev = counts["by_severity"]
    return (
        f"total={counts['total']} "
        + " ".join(f"{k}={sev.get(k, 0)}" for k in ("Critical", "High", "Medium", "Low"))
    )


def cmd_parse(args: argparse.Namespace) -> int:
    events = parse_log_file(args.log)
    kinds: dict[str, int] = {}
    for ev in events:
        kinds[ev.event_type] = kinds.get(ev.event_type, 0) + 1
    print(f"events: {len(events)}")
    for kind in sorted(kinds):
        print(f"  {kind}: {kinds[kind]}")
    print(f"phi_events: {sum(1 for e in events if e.touches_phi())}")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    users = load_users(args.users)
    events = parse_log_file(args.log)
    fim_result = None
    if args.fim_root and args.baseline:
        fim_result = check_baseline(args.fim_root, load_baseline(args.baseline))
    alerts = run_all_rules(events, users, fim_result)
    dataset = Path(args.log).stem
    db_path = Path(args.db) if args.db else PROJECT_ROOT / "data" / "alerts.db"
    conn = init_db(db_path)
    clear_dataset(conn, dataset)
    insert_alerts(conn, alerts, dataset=dataset)
    summary = build_summary(alerts, len(events), dataset, fim_result)
    if args.json_out:
        write_json_report(summary, args.json_out)
        print(f"json report: {args.json_out}")
    if args.md_out:
        write_markdown_report(summary, args.md_out)
        print(f"markdown report: {args.md_out}")
    counts = count_alerts(conn, dataset)
    print(f"dataset: {dataset}  events: {len(events)}")
    print(f"alerts: {_fmt_counts(counts)}")
    if fim_result is not None:
        print(
            f"fim: baseline={fim_result.baseline_files} "
            f"current={fim_result.current_files} "
            f"changes={len(fim_result.changes)} "
            f"(modified={len(fim_result.modified)} "
            f"added={len(fim_result.added)} "
            f"deleted={len(fim_result.deleted)})"
        )
    for alert in alerts:
        print(
            f"  [{alert.severity}] {alert.rule_id} {alert.title} "
            f"({alert.username or 'system'})"
        )
    return exit_code_for(alerts)


def cmd_fim_baseline(args: argparse.Namespace) -> int:
    baseline = build_baseline(args.root)
    save_baseline(baseline, args.out)
    print(f"baseline: {len(baseline)} files -> {args.out}")
    return 0


def cmd_fim_check(args: argparse.Namespace) -> int:
    baseline = load_baseline(args.baseline)
    result = check_baseline(args.root, baseline)
    print(
        f"fim: baseline={result.baseline_files} current={result.current_files} "
        f"changes={len(result.changes)}"
    )
    for change in result.changes:
        print(f"  {change.kind}: {change.path}")
    if args.db:
        users = load_users(args.users)
        alerts = run_all_rules([], users, result)
        conn = init_db(args.db)
        clear_dataset(conn, "fim")
        insert_alerts(conn, alerts, dataset="fim")
        print(f"alerts: {_fmt_counts(count_alerts(conn, 'fim'))}")
        return exit_code_for(alerts)
    return 1 if result.changes else 0


def cmd_report(args: argparse.Namespace) -> int:
    conn = init_db(args.db)
    alerts = list_alerts(conn, dataset=args.dataset) if args.dataset else list_alerts(conn)
    summary = build_summary(alerts, 0, args.dataset or "all")
    if args.format in ("json", "both"):
        write_json_report(summary, args.json_out)
        print(f"json report: {args.json_out}")
    if args.format in ("md", "both"):
        write_markdown_report(summary, args.md_out)
        print(f"markdown report: {args.md_out}")
    print(f"alerts: {summary['alerts_total']}")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    conn = init_db(args.db)
    if args.set_status:
        ok = set_status(conn, args.alert_id, args.set_status)
        print("updated" if ok else "not found / invalid status")
        return 0 if ok else 2
    alerts = list_alerts(conn, status=args.status, dataset=args.dataset)
    print(f"alerts: {len(alerts)}")
    for alert in alerts:
        print(
            f"  #{alert.id} [{alert.severity}] {alert.rule_id} "
            f"{alert.title} — {alert.username or 'system'} "
            f"({alert.status})"
        )
    return 0


def cmd_seed(_args: argparse.Namespace) -> int:
    from src.seed import generate_all

    counts = generate_all()
    print(f"normal_week.log: {counts['normal_week_events']} events")
    print(f"incident.log: {counts['incident_events']} events")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="healthcare-audit",
        description="Linux audit & file integrity monitor for HIPAA readiness "
        "(synthetic lab data).",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("parse", help="Parse an auditd-style log and count events.")
    p.add_argument("log")
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("analyze", help="Run all rules over a log.")
    p.add_argument("log")
    p.add_argument("--db", default=None, help="SQLite alert DB (default data/alerts.db)")
    p.add_argument("--users", default=None)
    p.add_argument("--fim-root", default=None)
    p.add_argument("--baseline", default=None)
    p.add_argument("--json-out", default=None)
    p.add_argument("--md-out", default=None)
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("fim-baseline", help="Write a SHA-256 baseline for a tree.")
    p.add_argument("root")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_fim_baseline)

    p = sub.add_parser("fim-check", help="Compare a tree against a baseline.")
    p.add_argument("root")
    p.add_argument("--baseline", required=True)
    p.add_argument("--db", default=None)
    p.add_argument("--users", default=None)
    p.set_defaults(func=cmd_fim_check)

    p = sub.add_parser("report", help="Render reports from stored alerts.")
    p.add_argument("--db", required=True)
    p.add_argument("--dataset", default=None)
    p.add_argument("--format", choices=["json", "md", "both"], default="both")
    p.add_argument("--json-out", default="reports/report.json")
    p.add_argument("--md-out", default="reports/report.md")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("triage", help="List alerts or change a triage status.")
    p.add_argument("--db", required=True)
    p.add_argument("--status", default=None)
    p.add_argument("--dataset", default=None)
    p.add_argument("--alert-id", type=int, default=None)
    p.add_argument("--set-status", default=None,
                   choices=["open", "investigating", "resolved", "false_positive"])
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("seed", help="Regenerate the synthetic datasets.")
    p.set_defaults(func=cmd_seed)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
