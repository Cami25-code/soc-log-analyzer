"""Interface en ligne de commande : `python -m soc_analyzer analyze|generate-sample`."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date

from soc_analyzer.detectors import analyze
from soc_analyzer.models import Alert, Severity
from soc_analyzer.parser import ParseResult, parse_lines
from soc_analyzer.sample import generate_sample_log

_SEVERITIES = {s.name.lower(): s for s in Severity}


def format_text(alerts: list[Alert], result: ParseResult) -> str:
    out = [
        "SOC Log Analyzer",
        f"Lines read: {result.total_lines} | Events parsed: {len(result.events)} "
        f"| Skipped: {result.skipped_lines}",
        "",
        f"{len(alerts)} alert(s)",
    ]
    for alert in alerts:
        who = [f"{label}: {value}" for label, value in (("ip", alert.src_ip), ("user", alert.user)) if value]
        out += [
            "",
            f"[{alert.severity.name}] {alert.rule}",
            f"  {alert.description}",
            f"  when: {alert.first_seen:%Y-%m-%d %H:%M:%S} -> {alert.last_seen:%H:%M:%S}"
            + ("".join(f" | {w}" for w in who)),
        ]
    return "\n".join(out)


def format_json(alerts: list[Alert], result: ParseResult) -> str:
    payload = {
        "summary": {
            "lines_read": result.total_lines,
            "events_parsed": len(result.events),
            "lines_skipped": result.skipped_lines,
            "alerts": len(alerts),
        },
        "alerts": [a.to_dict() for a in alerts],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc_analyzer", description="Detect suspicious activity in Linux auth logs.")
    commands = parser.add_subparsers(dest="command")

    run = commands.add_parser("analyze", help="analyze a log file ('-' reads standard input)")
    run.add_argument("path")
    run.add_argument("--year", type=int, default=date.today().year, help="year of the log (syslog timestamps have none)")
    run.add_argument("--format", choices=["text", "json"], default="text")
    run.add_argument("--min-severity", choices=sorted(_SEVERITIES), default="low")

    gen = commands.add_parser("generate-sample", help="write a synthetic auth.log with injected attacks")
    gen.add_argument("--output", "-o", default="-", help="output file ('-' = standard output)")
    gen.add_argument("--seed", type=int, default=42)
    gen.add_argument("--year", type=int, default=2026)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "generate-sample":
        text = "\n".join(generate_sample_log(seed=args.seed, year=args.year)) + "\n"
        if args.output == "-":
            sys.stdout.write(text)
        else:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(text)
        return 0

    if args.command == "analyze":
        try:
            if args.path == "-":
                result = parse_lines(sys.stdin, args.year)
            else:
                with open(args.path, encoding="utf-8", errors="replace") as handle:
                    result = parse_lines(handle, args.year)
        except OSError as error:
            print(f"error: cannot read {args.path}: {error}", file=sys.stderr)
            return 2
        minimum = _SEVERITIES[args.min_severity]
        alerts = [a for a in analyze(result.events) if a.severity >= minimum]
        formatter = format_json if args.format == "json" else format_text
        print(formatter(alerts, result))
        return 0

    parser.print_help()
    return 1
