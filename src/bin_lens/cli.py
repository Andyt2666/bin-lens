"""Command-line interface for bin-lens."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_binary
from .differ import diff_reports
from .models import BinaryFormat, Severity
from .parsers import detect_format, parse_binary_bytes
from .reporters import (
    render_diff_json,
    render_diff_text,
    render_html,
    render_json,
    render_sarif,
    render_scan_json,
    render_scan_text,
    render_text,
)
from .utils import extract_strings

_SEV_CHOICES = [s.value for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bin-lens",
        description="Zero-dependency ELF, PE/COFF, and Mach-O binary forensic & hardening auditor.",
    )
    parser.add_argument("--version", action="version", version=f"bin-lens {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # inspect
    p_inspect = subparsers.add_parser("inspect", help="Inspect binary headers, hardening, sections, and findings.")
    p_inspect.add_argument("target", help="Path to ELF, PE, or Mach-O binary.")
    p_inspect.add_argument("--format", choices=["text", "json", "html", "sarif"], default="text")
    p_inspect.add_argument("--output", "-o", help="Write report to file instead of stdout.")
    p_inspect.add_argument("--strings", action="store_true", help="Include extracted IOC-tagged strings.")

    # audit
    p_audit = subparsers.add_parser("audit", help="Audit a binary and optionally fail CI on severity threshold.")
    p_audit.add_argument("target", help="Path to ELF, PE, or Mach-O binary.")
    p_audit.add_argument("--format", choices=["text", "json", "html", "sarif"], default="text")
    p_audit.add_argument("--output", "-o", help="Write report to file instead of stdout.")
    p_audit.add_argument("--fail-on", choices=_SEV_CHOICES, default=None, help="Exit 1 if any finding >= severity.")
    p_audit.add_argument("--min-score", type=int, default=None, help="Exit 1 if hardening score < threshold.")

    # diff
    p_diff = subparsers.add_parser("diff", help="Compare two binary builds for hardening regressions & symbol/section deltas.")
    p_diff.add_argument("old_target", help="Baseline binary path.")
    p_diff.add_argument("new_target", help="New binary path.")
    p_diff.add_argument("--format", choices=["text", "json"], default="text")
    p_diff.add_argument("--output", "-o", help="Write diff report to file.")
    p_diff.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if any hardening control regressed.")

    # scan
    p_scan = subparsers.add_parser("scan", help="Recursively scan a directory for ELF/PE/Mach-O binaries.")
    p_scan.add_argument("directory", help="Directory to scan.")
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_scan.add_argument("--output", "-o", help="Write scan report to file.")
    p_scan.add_argument("--fail-on", choices=_SEV_CHOICES, default=None, help="Exit 1 if any finding >= severity.")

    # strings
    p_str = subparsers.add_parser("strings", help="Extract ASCII/UTF-16LE strings with IOC classification.")
    p_str.add_argument("target", help="Path to binary.")
    p_str.add_argument("--min-len", type=int, default=5, help="Minimum string length (default: 5).")
    p_str.add_argument("--ioc-only", action="store_true", help="Only print URLs, IPs, sensitive paths, and commands.")
    p_str.add_argument("--limit", type=int, default=200, help="Maximum strings to emit.")

    return parser


def _write_or_print(content: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content + ("\n" if not content.endswith("\n") else ""))


def _load_and_audit(path_str: str, include_strings: bool = False):
    p = Path(path_str)
    raw = p.read_bytes()
    info = parse_binary_bytes(raw, path=str(p))
    return analyze_binary(info, raw_bytes=raw, include_strings=include_strings)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "inspect":
        report = _load_and_audit(args.target, include_strings=args.strings)
        if args.format == "json":
            out = render_json(report)
        elif args.format == "html":
            out = render_html(report)
        elif args.format == "sarif":
            out = render_sarif([report])
        else:
            out = render_text(report, show_strings=args.strings)
        _write_or_print(out, args.output)
        return 0

    if args.command == "audit":
        report = _load_and_audit(args.target, include_strings=False)
        if args.format == "json":
            out = render_json(report)
        elif args.format == "html":
            out = render_html(report)
        elif args.format == "sarif":
            out = render_sarif([report])
        else:
            out = render_text(report)
        _write_or_print(out, args.output)

        exit_code = 0
        if args.fail_on is not None:
            thresh = Severity(args.fail_on).rank
            if any(f.severity.rank >= thresh for f in report.findings):
                exit_code = 1
        if args.min_score is not None and report.scorecard.score < args.min_score:
            exit_code = 1
        return exit_code

    if args.command == "diff":
        old_rep = _load_and_audit(args.old_target)
        new_rep = _load_and_audit(args.new_target)
        diff = diff_reports(old_rep, new_rep)
        out = render_diff_json(diff) if args.format == "json" else render_diff_text(diff)
        _write_or_print(out, args.output)
        if args.fail_on_regression and diff.has_regressions:
            return 1
        return 0

    if args.command == "scan":
        root = Path(args.directory)
        if not root.is_dir():
            sys.stderr.write(f"Error: not a directory: {root}\n")
            return 2
        reports = []
        for file_path in sorted(root.rglob("*")):
            if not file_path.is_file():
                continue
            try:
                with file_path.open("rb") as fh:
                    head = fh.read(4)
            except OSError:
                continue
            if head in (
                b"\x7fELF",
                b"\xfe\xed\xfa\xce",
                b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf",
                b"\xcf\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe",
                b"\xbe\xba\xfe\xca",
                b"\xca\xfe\xba\xbf",
                b"\xbf\xba\xfe\xca",
            ) or head[:2] == b"MZ":
                try:
                    raw = file_path.read_bytes()
                    if detect_format(raw) != BinaryFormat.UNKNOWN:
                        info = parse_binary_bytes(raw, path=str(file_path))
                        reports.append(analyze_binary(info, raw_bytes=raw))
                except Exception as exc:  # pragma: no cover - defensive
                    sys.stderr.write(f"Warning: failed to parse {file_path}: {exc}\n")

        if args.format == "json":
            out = render_scan_json(reports)
        elif args.format == "sarif":
            out = render_sarif(reports)
        else:
            out = render_scan_text(reports)
        _write_or_print(out, args.output)

        if args.fail_on is not None:
            thresh = Severity(args.fail_on).rank
            for rep in reports:
                if any(f.severity.rank >= thresh for f in rep.findings):
                    return 1
        return 0

    if args.command == "strings":
        data = Path(args.target).read_bytes()
        matches = extract_strings(
            data,
            min_len=args.min_len,
            max_matches=args.limit,
            ioc_only=args.ioc_only,
        )
        for m in matches:
            sys.stdout.write(f"0x{m.offset:06x} [{m.encoding:<8}] ({m.category:<7}) {m.value}\n")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
