"""Output reporters: Terminal Text, JSON, SARIF 2.1.0, and self-contained HTML."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Iterable

from . import __version__
from .analyzer import summarize_scan
from .models import (
    AuditReport,
    BinaryDiffReport,
    ControlStatus,
    Severity,
)

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_STATUS_BADGE = {
    ControlStatus.ENABLED: "[PASS]",
    ControlStatus.PARTIAL: "[PARTIAL]",
    ControlStatus.DISABLED: "[FAIL]",
    ControlStatus.NOT_APPLICABLE: "[N/A]",
    ControlStatus.UNKNOWN: "[UNKNOWN]",
}


def render_text(report: AuditReport, show_strings: bool = False) -> str:
    b = report.binary
    sc = report.scorecard
    lines: list[str] = [
        f"=== bin-lens Forensic Report: {Path(b.path).name} ===",
        f"Path         : {b.path}",
        f"Format       : {b.format.value} ({b.bits}-bit, {b.endianness}-endian, {b.arch})",
        f"Type         : {b.binary_type}",
        f"File Size    : {b.file_size:,} bytes | Overall Entropy: {b.overall_entropy:.4f} bits/byte",
        f"SHA-256      : {b.sha256}",
        f"Entry Point  : 0x{b.entry_point:x}" if b.entry_point else "Entry Point  : 0x0",
        f"Hardening    : {sc.score}/100 (Grade {sc.grade})",
    ]
    if b.interpreter:
        lines.append(f"Interpreter  : {b.interpreter}")
    if b.build_id:
        lines.append(f"Build ID/UUID: {b.build_id}")
    if b.pdb_path:
        lines.append(f"PDB Path     : {b.pdb_path}")

    lines.append("")
    lines.append("--- Hardening Scorecard ---")
    for ctrl in sc.controls:
        badge = _STATUS_BADGE.get(ctrl.status, "[?]")
        lines.append(f"  {badge:<10} {ctrl.name:<22} {ctrl.detail}")

    if b.sections:
        lines.append("")
        lines.append(f"--- Sections ({len(b.sections)}) ---")
        lines.append(f"  {'Name':<22} {'Perm':<6} {'VirtSize':>10} {'RawSize':>10} {'Entropy':>8}")
        for sec in b.sections[:30]:
            lines.append(
                f"  {sec.name[:22]:<22} {sec.perm_string:<6} {sec.virtual_size:>10} {sec.raw_size:>10} {sec.entropy:>8.3f}"
            )

    if b.libraries:
        lines.append("")
        lines.append(f"--- Linked Libraries ({len(b.libraries)}) ---")
        lines.append("  " + ", ".join(b.libraries[:25]))

    if b.rich_entries:
        status = "valid" if b.rich_checksum_valid else "INVALID"
        lines.append("")
        lines.append(f"--- PE Rich Header ({len(b.rich_entries)} entries, checksum={status}) ---")
        for re_entry in b.rich_entries[:10]:
            lines.append(
                f"  {re_entry.product_name:<22} prod=0x{re_entry.product_id:04x} build={re_entry.build_id} count={re_entry.count}"
            )

    if report.findings:
        lines.append("")
        lines.append(f"--- Findings ({len(report.findings)}) ---")
        for f in report.findings:
            lines.append(f"  [{f.severity.value.upper():<8}] {f.rule_id} - {f.title}")
            lines.append(f"             {f.message}")
            if f.evidence:
                lines.append(f"             Evidence: {f.evidence}")
            if f.remediation:
                lines.append(f"             Fix     : {f.remediation}")
    else:
        lines.append("")
        lines.append("--- Findings (0) ---")
        lines.append("  No security or forensic issues detected.")

    if show_strings and report.strings:
        lines.append("")
        lines.append(f"--- Extracted Strings ({len(report.strings)}) ---")
        for sm in report.strings[:80]:
            lines.append(f"  0x{sm.offset:06x} [{sm.encoding:<8}] ({sm.category:<7}) {sm.value}")

    if b.parse_warnings:
        lines.append("")
        lines.append("--- Parser Warnings ---")
        for w in b.parse_warnings:
            lines.append(f"  * {w}")

    return "\n".join(lines)


def render_scan_text(reports: list[AuditReport]) -> str:
    summary = summarize_scan(reports)
    lines = [
        "=== bin-lens Directory Scan Summary ===",
        f"Scanned Binaries : {summary['scanned_files']}",
        f"Average Score    : {summary['average_hardening_score']}/100",
        f"Findings         : {summary['findings_by_severity']}",
        "",
        f"  {'File':<36} {'Format':<10} {'Arch':<10} {'Score':>7} {'Findings':>8}",
    ]
    for rep in reports:
        b = rep.binary
        lines.append(
            f"  {Path(b.path).name[:36]:<36} {b.format.value:<10} {b.arch[:10]:<10} {rep.scorecard.score:>3}/100 {len(rep.findings):>8}"
        )
    return "\n".join(lines)


def render_diff_text(diff: BinaryDiffReport) -> str:
    lines = [
        "=== bin-lens Binary Diff ===",
        f"Old Binary   : {diff.old_path} ({diff.old_format.value})",
        f"New Binary   : {diff.new_path} ({diff.new_format.value})",
        f"Size Delta   : {diff.size_delta:+,} bytes",
        f"Entropy Delta: {diff.entropy_delta:+.4f} bits/byte",
        f"Regressions  : {'YES' if diff.has_regressions else 'None'}",
    ]
    if diff.hardening_changes:
        lines.append("")
        lines.append("--- Hardening Changes ---")
        for hc in diff.hardening_changes:
            tag = "[REGRESSION]" if hc.regression else "[CHANGED]   "
            lines.append(
                f"  {tag} {hc.control:<22} {hc.old_status.value} -> {hc.new_status.value}"
            )
    if diff.added_libraries or diff.removed_libraries:
        lines.append("")
        lines.append("--- Library Dependency Changes ---")
        for lib in diff.added_libraries:
            lines.append(f"  + {lib}")
        for lib in diff.removed_libraries:
            lines.append(f"  - {lib}")
    if diff.added_exports or diff.removed_exports:
        lines.append("")
        lines.append("--- Exported Symbol Changes ---")
        for sym in diff.added_exports[:30]:
            lines.append(f"  + {sym}")
        for sym in diff.removed_exports[:30]:
            lines.append(f"  - {sym}")
    if diff.added_imports or diff.removed_imports:
        lines.append("")
        lines.append("--- Imported Symbol Changes ---")
        for sym in diff.added_imports[:30]:
            lines.append(f"  + {sym}")
        for sym in diff.removed_imports[:30]:
            lines.append(f"  - {sym}")
    changed_secs = [s for s in diff.section_deltas if s.change_type != "unchanged"]
    if changed_secs:
        lines.append("")
        lines.append("--- Section Changes ---")
        for sd in changed_secs:
            lines.append(
                f"  [{sd.change_type:<8}] {sd.name:<20} size: {sd.old_raw_size} -> {sd.new_raw_size} | entropy: {sd.old_entropy} -> {sd.new_entropy}"
            )
    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_scan_json(reports: list[AuditReport]) -> str:
    payload = {
        "summary": summarize_scan(reports),
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_diff_json(diff: BinaryDiffReport) -> str:
    return json.dumps(diff.to_dict(), indent=2, ensure_ascii=False)


def render_sarif(reports: Iterable[AuditReport]) -> str:
    items = list(reports)
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for rep in items:
        for f in rep.findings:
            if f.rule_id not in rules_by_id:
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.message},
                    "help": {"text": f.remediation or f.message},
                    "properties": {"category": f.category, "severity": f.severity.value},
                }
            loc_uri = (f.location or rep.binary.path).replace("\\", "/")
            msg_text = f"{f.message}"
            if f.evidence:
                msg_text += f" (Evidence: {f.evidence})"
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {"text": msg_text},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": loc_uri},
                            }
                        }
                    ],
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "bin-lens",
                        "version": __version__,
                        "informationUri": "https://github.com/Andyt2666/bin-lens",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_html(report: AuditReport) -> str:
    b = report.binary
    sc = report.scorecard
    esc = html.escape

    ctrl_cards = []
    for c in sc.controls:
        cls = {
            ControlStatus.ENABLED: "status-pass",
            ControlStatus.PARTIAL: "status-warn",
            ControlStatus.DISABLED: "status-fail",
            ControlStatus.NOT_APPLICABLE: "status-na",
            ControlStatus.UNKNOWN: "status-na",
        }[c.status]
        ctrl_cards.append(
            f'<div class="ctrl-card {cls}">'
            f'<div class="ctrl-name">{esc(c.name)}</div>'
            f'<div class="ctrl-status">{esc(c.status.value.upper())}</div>'
            f'<div class="ctrl-detail">{esc(c.detail)}</div>'
            f"</div>"
        )

    sec_bars = []
    max_raw = max((s.raw_size for s in b.sections), default=1) or 1
    for s in b.sections[:24]:
        pct = max(2, int((s.raw_size / max_raw) * 100))
        ent_pct = min(100, int((s.entropy / 8.0) * 100))
        ent_cls = "ent-high" if s.entropy >= 7.2 else ("ent-mid" if s.entropy >= 6.0 else "ent-low")
        sec_bars.append(
            f"<tr>"
            f"<td><code>{esc(s.name)}</code></td>"
            f"<td><code>{esc(s.perm_string)}</code></td>"
            f"<td>{s.raw_size:,}</td>"
            f"<td><div class='bar-wrap'><div class='bar-size' style='width:{pct}%'></div></div></td>"
            f"<td>{s.entropy:.3f}</td>"
            f"<td><div class='bar-wrap'><div class='bar-ent {ent_cls}' style='width:{ent_pct}%'></div></div></td>"
            f"</tr>"
        )

    finding_rows = []
    for f in report.findings:
        finding_rows.append(
            f"<tr class='finding-row' data-sev='{esc(f.severity.value)}'>"
            f"<td><span class='sev sev-{esc(f.severity.value)}'>{esc(f.severity.value.upper())}</span></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><strong>{esc(f.title)}</strong><div class='muted'>{esc(f.message)}</div>"
            f"{'<div class=\"evidence\">Evidence: ' + esc(f.evidence) + '</div>' if f.evidence else ''}"
            f"{'<div class=\"remed\">Fix: ' + esc(f.remediation) + '</div>' if f.remediation else ''}</td>"
            f"</tr>"
        )

    libs_html = "".join(f"<span class='chip'>{esc(lib)}</span>" for lib in b.libraries[:40]) or "<span class='muted'>None</span>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bin-lens Report - {esc(Path(b.path).name)}</title>
<style>
  :root {{
    --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8;
    --pass: #10b981; --warn: #f59e0b; --fail: #ef4444; --info: #38bdf8;
  }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1140px; margin: 0 auto; }}
  h1, h2 {{ margin: 0 0 12px; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; flex-wrap: wrap; gap: 16px; }}
  .score-box {{ text-align: center; background: #0b1220; border: 1px solid var(--border); border-radius: 10px; padding: 12px 22px; }}
  .score-num {{ font-size: 2rem; font-weight: 700; color: {('#10b981' if sc.score >= 75 else ('#f59e0b' if sc.score >= 50 else '#ef4444'))}; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-bottom: 20px; }}
  .meta-item {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; font-size: 0.9rem; }}
  .ctrl-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .ctrl-card {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--muted); border-radius: 8px; padding: 12px; }}
  .status-pass {{ border-left-color: var(--pass); }}
  .status-warn {{ border-left-color: var(--warn); }}
  .status-fail {{ border-left-color: var(--fail); }}
  .ctrl-name {{ font-weight: 600; }}
  .ctrl-status {{ font-size: 0.78rem; font-weight: 700; margin: 4px 0; }}
  .ctrl-detail {{ font-size: 0.82rem; color: var(--muted); }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 20px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  .bar-wrap {{ width: 120px; height: 10px; background: #0b1220; border-radius: 6px; overflow: hidden; }}
  .bar-size {{ height: 100%; background: #38bdf8; }}
  .bar-ent {{ height: 100%; }}
  .ent-low {{ background: #10b981; }}
  .ent-mid {{ background: #f59e0b; }}
  .ent-high {{ background: #ef4444; }}
  .sev {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #991b1b; color: #fee2e2; }}
  .sev-medium {{ background: #78350f; color: #fef3c7; }}
  .sev-low {{ background: #1e3a8a; color: #dbeafe; }}
  .sev-info {{ background: #334155; color: #cbd5e1; }}
  .chip {{ display: inline-block; background: #0b1220; border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; margin: 3px; font-size: 0.82rem; font-family: monospace; }}
  .muted {{ color: var(--muted); font-size: 0.86rem; }}
  .evidence {{ color: #cbd5e1; font-size: 0.83rem; margin-top: 4px; }}
  .remed {{ color: #6ee7b7; font-size: 0.83rem; margin-top: 2px; }}
  .filter-bar {{ display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }}
  .filter-btn {{ background: #0b1220; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 12px; cursor: pointer; }}
  .filter-btn.active {{ border-color: var(--info); color: var(--info); }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>bin-lens Forensic Audit</h1>
      <div class="muted">{esc(b.path)}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{sc.score}/100</div>
      <div>Grade {esc(sc.grade)}</div>
    </div>
  </div>

  <div class="meta-grid">
    <div class="meta-item"><strong>Format</strong><br>{esc(b.format.value)} ({b.bits}-bit, {esc(b.arch)})</div>
    <div class="meta-item"><strong>Type</strong><br>{esc(b.binary_type)}</div>
    <div class="meta-item"><strong>Size & Entropy</strong><br>{b.file_size:,} B &middot; {b.overall_entropy:.4f} bits/B</div>
    <div class="meta-item"><strong>SHA-256</strong><br><code>{esc(b.sha256[:24])}...</code></div>
  </div>

  <h2>Hardening Scorecard</h2>
  <div class="ctrl-grid">{''.join(ctrl_cards)}</div>

  <div class="panel">
    <h2>Findings ({len(report.findings)})</h2>
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterSev('all', this)">All</button>
      <button class="filter-btn" onclick="filterSev('critical', this)">Critical</button>
      <button class="filter-btn" onclick="filterSev('high', this)">High</button>
      <button class="filter-btn" onclick="filterSev('medium', this)">Medium</button>
      <button class="filter-btn" onclick="filterSev('low', this)">Low</button>
      <button class="filter-btn" onclick="filterSev('info', this)">Info</button>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Details</th></tr></thead>
      <tbody>{''.join(finding_rows) or '<tr><td colspan="3" class="muted">No findings.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>Section Map & Entropy</h2>
    <table>
      <thead><tr><th>Name</th><th>Perm</th><th>Raw Size</th><th>Size Profile</th><th>Entropy</th><th>Entropy Profile</th></tr></thead>
      <tbody>{''.join(sec_bars) or '<tr><td colspan="6" class="muted">No sections parsed.</td></tr>'}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>Linked Libraries ({len(b.libraries)})</h2>
    <div>{libs_html}</div>
  </div>
</div>
<script>
function filterSev(sev, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding-row').forEach(row => {{
    row.style.display = (sev === 'all' || row.dataset.sev === sev) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""
