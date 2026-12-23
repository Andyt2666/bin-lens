"""Tests for cross-build binary diffing and regression detection."""

from __future__ import annotations

from bin_lens.analyzer import analyze_binary
from bin_lens.differ import diff_reports
from bin_lens.parsers import parse_binary_bytes
from builders import build_elf64


def test_diff_detects_hardening_regression_and_symbol_changes():
    v1_bytes = build_elf64(
        nx=True,
        relro="full",
        pie_flag=True,
        needed=("libc.so.6",),
        imports=("printf", "__stack_chk_fail"),
        exports=("api_v1", "shared_fn"),
    )
    v2_bytes = build_elf64(
        e_type=2,
        nx=False,
        relro="partial",
        pie_flag=False,
        needed=("libc.so.6", "libcurl.so.4"),
        imports=("printf", "system"),
        exports=("shared_fn", "api_v2"),
        high_entropy_section=True,
    )

    rep1 = analyze_binary(parse_binary_bytes(v1_bytes, "v1.elf"))
    rep2 = analyze_binary(parse_binary_bytes(v2_bytes, "v2.elf"))
    diff = diff_reports(rep1, rep2)

    assert diff.has_regressions is True
    regressed_ctrls = {c.control for c in diff.hardening_changes if c.regression}
    assert {"NX / DEP", "PIE / ASLR", "RELRO", "Stack Canary"}.issubset(regressed_ctrls)
    assert diff.added_libraries == ["libcurl.so.4"]
    assert diff.removed_libraries == []
    assert diff.added_exports == ["api_v2"]
    assert diff.removed_exports == ["api_v1"]
    assert diff.added_imports == ["system"]
    assert diff.removed_imports == ["__stack_chk_fail"]
    assert any(sd.name == ".packed" and sd.change_type == "added" for sd in diff.section_deltas)
