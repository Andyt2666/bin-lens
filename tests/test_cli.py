"""End-to-end CLI tests for inspect, audit, diff, scan, and strings subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from bin_lens.cli import main
from builders import build_elf64, build_macho64, build_pe64


def test_cli_inspect_and_audit_exit_codes(tmp_path: Path, capsys):
    bad_elf = tmp_path / "bad.elf"
    bad_elf.write_bytes(build_elf64(nx=False, relro="none", e_type=2, pie_flag=False))

    out_html = tmp_path / "report.html"
    rc = main(["inspect", str(bad_elf), "--format", "html", "-o", str(out_html)])
    assert rc == 0
    assert "<!DOCTYPE html>" in out_html.read_text(encoding="utf-8")

    # Audit should fail with --fail-on high
    rc_fail = main(["audit", str(bad_elf), "--fail-on", "high", "--format", "json"])
    assert rc_fail == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["binary"]["format"] == "ELF"

    # Audit --min-score on hardened binary should pass
    good_elf = tmp_path / "good.elf"
    good_elf.write_bytes(build_elf64(nx=True, relro="full", pie_flag=True, cet_flags=0x3))
    rc_pass = main(["audit", str(good_elf), "--min-score", "90"])
    assert rc_pass == 0


def test_cli_diff_regression_flag(tmp_path: Path, capsys):
    v1 = tmp_path / "v1.elf"
    v2 = tmp_path / "v2.elf"
    v1.write_bytes(build_elf64(nx=True, relro="full", pie_flag=True))
    v2.write_bytes(build_elf64(nx=False, relro="none", e_type=2, pie_flag=False))

    rc = main(["diff", str(v1), str(v2), "--fail-on-regression", "--format", "json"])
    assert rc == 1
    diff_data = json.loads(capsys.readouterr().out)
    assert diff_data["size_delta"] is not None
    assert any(c["regression"] for c in diff_data["hardening_changes"])


def test_cli_scan_directory_and_strings(tmp_path: Path, capsys):
    (tmp_path / "a.elf").write_bytes(build_elf64())
    (tmp_path / "b.dll").write_bytes(build_pe64(is_dll=True))
    (tmp_path / "c.macho").write_bytes(build_macho64())
    (tmp_path / "notes.txt").write_text("MZ not actually a PE file", encoding="utf-8")

    sarif_path = tmp_path / "scan.sarif"
    rc = main(["scan", str(tmp_path), "--format", "sarif", "-o", str(sarif_path)])
    assert rc == 0
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    rc_scan_json = main(["scan", str(tmp_path), "--format", "json"])
    assert rc_scan_json == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert scan_data["summary"]["scanned_files"] == 3

    payload = b"\x00\x00http://c2.example.invalid/beacon\x00/bin/sh -c id\x00"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(payload)
    rc_str = main(["strings", str(sample), "--ioc-only"])
    assert rc_str == 0
    out = capsys.readouterr().out
    assert "http://c2.example.invalid/beacon" in out
    assert "(command)" in out
