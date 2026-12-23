"""Tests for hardening scorecard and security/forensic rules engine."""

from __future__ import annotations

from bin_lens.analyzer import analyze_binary
from bin_lens.models import ControlStatus, Severity
from bin_lens.parsers import parse_binary_bytes
from builders import build_elf64, build_fat_macho, build_macho64, build_pe64


def test_hardened_elf_gets_high_score():
    data = build_elf64(nx=True, relro="full", pie_flag=True, cet_flags=0x3)
    report = analyze_binary(parse_binary_bytes(data, "hardened.elf"))
    assert report.scorecard.score == 100
    assert report.scorecard.grade == "A"
    assert not any(f.severity.rank >= Severity.LOW.rank for f in report.findings)


def test_insecure_elf_triggers_expected_rules():
    data = build_elf64(
        e_type=2,  # ET_EXEC (non-PIE)
        nx=False,
        relro="none",
        pie_flag=False,
        rpath=".:/tmp/evil",
        imports=("gets", "strcpy", "system"),
        rwx_section=True,
        high_entropy_section=True,
        cet_flags=0,
    )
    report = analyze_binary(parse_binary_bytes(data, "vuln.elf"))
    rule_ids = {f.rule_id for f in report.findings}

    assert "BIN-HARD-001" in rule_ids  # NX disabled
    assert "BIN-HARD-002" in rule_ids  # PIE disabled
    assert "BIN-HARD-003" in rule_ids  # RELRO none
    assert "BIN-HARD-004" in rule_ids  # No stack canary
    assert "BIN-MEM-001" in rule_ids   # RWX section
    assert "BIN-RPATH-001" in rule_ids # Insecure RPATH
    assert "BIN-API-001" in rule_ids   # gets/strcpy/system
    assert "BIN-FORENSIC-002" in rule_ids  # High entropy section
    assert report.scorecard.score < 30
    assert report.scorecard.grade == "F"
    assert report.max_severity == Severity.CRITICAL


def test_pe_forensic_rules_tls_upx_rich_pdb_injection():
    data = build_pe64(
        nx=False,
        aslr=False,
        cfg=False,
        signed=False,
        corrupt_rich_checksum=True,
        imports_by_dll={
            "KERNEL32.dll": ["VirtualAlloc", "VirtualProtect", "CreateRemoteThread", "WinExec"],
        },
        pdb_path=r"C:\Users\dev01\work\payload.pdb",
        tls_callbacks=1,
        rwx_section=True,
        packed_upx=True,
    )
    report = analyze_binary(parse_binary_bytes(data, "suspect.exe"))
    rule_ids = {f.rule_id for f in report.findings}

    assert "BIN-HARD-001" in rule_ids
    assert "BIN-HARD-002" in rule_ids
    assert "BIN-HARD-005" in rule_ids
    assert "BIN-HARD-007" in rule_ids
    assert "BIN-MEM-001" in rule_ids
    assert "BIN-API-001" in rule_ids
    assert "BIN-API-002" in rule_ids
    assert "BIN-FORENSIC-001" in rule_ids
    assert "BIN-FORENSIC-002" in rule_ids
    assert "BIN-FORENSIC-003" in rule_ids
    assert "BIN-PRIV-001" in rule_ids


def test_fat_macho_rolls_up_worst_slice_score():
    good_slice = build_macho64(cputype=0x0100000C, pie=True, nx=True, signed=True)
    bad_slice = build_macho64(
        cputype=0x01000007,
        pie=False,
        nx=False,
        no_heap_exec=False,
        signed=False,
        rpaths=("./libs",),
        imports=("_gets",),
        rwx_segment=True,
    )
    fat = build_fat_macho([(0x0100000C, good_slice), (0x01000007, bad_slice)])
    report = analyze_binary(parse_binary_bytes(fat, "fat_bin"))

    assert len(report.slice_reports) == 2
    assert report.scorecard.score == report.slice_reports[1].scorecard.score
    assert report.scorecard.get_control("Code Signature").status == ControlStatus.DISABLED
    assert any("[x86_64]" in f.message for f in report.findings)
