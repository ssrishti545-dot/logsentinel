"""Command-line interface for LogSentinel."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_log_file
from .reporter import render_terminal, write_html_report, write_json_report
from .storage import LogStore


def _find_demo_files() -> list[Path]:
    samples_dir = Path(__file__).resolve().parent.parent / "samples"
    if not samples_dir.is_dir():
        return []
    return sorted(p for p in samples_dir.iterdir() if p.is_file() and p.suffix in {".log", ".csv"})


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="Automated log analyzer & MITRE ATT&CK threat detector.",
    )
    parser.add_argument("targets", nargs="*", help="Log file(s) or folder(s) to analyze.")
    parser.add_argument(
        "--type",
        dest="log_type",
        choices=["auto", "auth", "web", "windows"],
        default="auto",
        help="Force log format instead of auto-detecting.",
    )
    parser.add_argument("--demo", action="store_true", help="Analyze built-in synthetic sample logs.")
    parser.add_argument(
        "--online",
        action="store_true",
        help="Enable AbuseIPDB / VirusTotal IP enrichment (requires API keys).",
    )
    parser.add_argument("--json", dest="json_out", metavar="FILE", help="Export JSON alert report.")
    parser.add_argument("--html", dest="html_out", metavar="FILE", help="Export HTML alert report.")
    parser.add_argument("--web", action="store_true", help="Launch interactive web dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for --web (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8090, help="Port for --web (default: 8090).")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show descriptions and raw evidence.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _collect_targets(raw: list[str], demo: bool) -> list[Path]:
    if demo:
        return _find_demo_files()
    files: list[Path] = []
    for item in raw:
        p = Path(item)
        if p.is_dir():
            files.extend(
                sorted(f for f in p.iterdir() if f.is_file() and f.suffix in {".log", ".csv", ".txt"})
            )
        elif p.is_file():
            files.append(p)
        else:
            print(f"Error: path not found: {p}", file=sys.stderr)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.web:
        from .webapp import run_server

        run_server(host=args.host, port=args.port)
        return 0

    if not args.targets and not args.demo:
        parser.print_help()
        return 1

    files = _collect_targets(args.targets, args.demo)
    if not files:
        print("Error: no log files found.", file=sys.stderr)
        return 1

    store = LogStore() if args.online else None
    reports = [
        analyze_log_file(
            f,
            log_type=args.log_type,
            online=args.online,
            cache_get=store.get_cached_ip if store else None,
            cache_set=store.set_cached_ip if store else None,
        )
        for f in files
    ]

    use_color = (not args.no_color) and sys.stdout.isatty()
    for idx, rep in enumerate(reports):
        if idx > 0:
            print()
        print(render_terminal(rep, use_color=use_color, verbose=args.verbose))

    if args.json_out:
        out = write_json_report(reports, args.json_out)
        print(f"\nSaved JSON report -> {out}")
    if args.html_out:
        out = write_html_report(reports, args.html_out)
        print(f"\nSaved HTML report -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
