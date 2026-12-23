"""Tests for Text, JSON, SARIF 2.1.0, and self-contained HTML reporters."""

from __future__ import annotations

import json

from bin_lens.analyzer import analyze_binary
from bin_lens.parsers import parse_binary_bytes
from bin_lens.reporters import render_html, render_json, render_sarif, render_text
from builders import build_pe64


def test_reporters_output_valid_formats():
    pe = build_pe64(
        nx=False,
        cfg=False,
        signed=False,
        pdb_path=r"C:\Users\builder\proj\app.pdb",
    )
    report = analyze_binary(parse_binary_bytes(pe, "app.exe"), raw_bytes=pe, include_strings=True)

    txt = render_text(report, show_strings=True)
    assert "bin-lens Forensic Report: app.exe" in txt
    assert "Hardening Scorecard" in txt
    assert "BIN-HARD-001" in txt

    parsed_json = json.loads(render_json(report))
    assert parsed_json["binary"]["format"] == "PE"
    assert parsed_json["scorecard"]["score"] < 100
    assert len(parsed_json["findings"]) >= 3

    sarif = json.loads(render_sarif([report]))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "bin-lens"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    html_doc = render_html(report)
    assert "<!DOCTYPE html>" in html_doc
    assert "Hardening Scorecard" in html_doc
    assert "https://cdn" not in html_doc  # Offline self-contained guarantee
    assert "BIN-HARD-001" in html_doc
