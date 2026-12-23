"""Cross-build binary comparison and hardening regression engine."""

from __future__ import annotations

from .models import (
    AuditReport,
    BinaryDiffReport,
    ControlStatus,
    HardeningDelta,
    SectionDelta,
)

_STATUS_STRENGTH = {
    ControlStatus.ENABLED: 3,
    ControlStatus.PARTIAL: 2,
    ControlStatus.DISABLED: 1,
    ControlStatus.UNKNOWN: 1,
    ControlStatus.NOT_APPLICABLE: 0,
}


def diff_reports(old_report: AuditReport, new_report: AuditReport) -> BinaryDiffReport:
    old_bin = old_report.binary
    new_bin = new_report.binary

    old_ctrls = {c.name: c.status for c in old_report.scorecard.controls}
    new_ctrls = {c.name: c.status for c in new_report.scorecard.controls}

    hardening_changes: list[HardeningDelta] = []
    for name in sorted(set(old_ctrls) | set(new_ctrls)):
        old_s = old_ctrls.get(name, ControlStatus.UNKNOWN)
        new_s = new_ctrls.get(name, ControlStatus.UNKNOWN)
        if old_s != new_s:
            regression = (
                old_s != ControlStatus.NOT_APPLICABLE
                and new_s != ControlStatus.NOT_APPLICABLE
                and _STATUS_STRENGTH[new_s] < _STATUS_STRENGTH[old_s]
            )
            hardening_changes.append(
                HardeningDelta(
                    control=name,
                    old_status=old_s,
                    new_status=new_s,
                    regression=regression,
                )
            )

    old_libs = set(old_bin.libraries)
    new_libs = set(new_bin.libraries)
    old_imps = {s.name for s in old_bin.imports}
    new_imps = {s.name for s in new_bin.imports}
    old_exps = {s.name for s in old_bin.exports}
    new_exps = {s.name for s in new_bin.exports}

    old_secs = {s.name: s for s in old_bin.sections}
    new_secs = {s.name: s for s in new_bin.sections}
    section_deltas: list[SectionDelta] = []

    for name in sorted(set(old_secs) | set(new_secs)):
        o_sec = old_secs.get(name)
        n_sec = new_secs.get(name)
        if o_sec is None and n_sec is not None:
            section_deltas.append(
                SectionDelta(
                    name=name,
                    old_raw_size=None,
                    new_raw_size=n_sec.raw_size,
                    old_entropy=None,
                    new_entropy=n_sec.entropy,
                    change_type="added",
                )
            )
        elif o_sec is not None and n_sec is None:
            section_deltas.append(
                SectionDelta(
                    name=name,
                    old_raw_size=o_sec.raw_size,
                    new_raw_size=None,
                    old_entropy=o_sec.entropy,
                    new_entropy=None,
                    change_type="removed",
                )
            )
        elif o_sec is not None and n_sec is not None:
            changed = (o_sec.raw_size != n_sec.raw_size) or (abs(o_sec.entropy - n_sec.entropy) >= 0.05)
            section_deltas.append(
                SectionDelta(
                    name=name,
                    old_raw_size=o_sec.raw_size,
                    new_raw_size=n_sec.raw_size,
                    old_entropy=o_sec.entropy,
                    new_entropy=n_sec.entropy,
                    change_type="modified" if changed else "unchanged",
                )
            )

    return BinaryDiffReport(
        old_path=old_bin.path,
        new_path=new_bin.path,
        old_format=old_bin.format,
        new_format=new_bin.format,
        size_delta=new_bin.file_size - old_bin.file_size,
        entropy_delta=round(new_bin.overall_entropy - old_bin.overall_entropy, 4),
        hardening_changes=hardening_changes,
        added_libraries=sorted(new_libs - old_libs),
        removed_libraries=sorted(old_libs - new_libs),
        added_imports=sorted(new_imps - old_imps),
        removed_imports=sorted(old_imps - new_imps),
        added_exports=sorted(new_exps - old_exps),
        removed_exports=sorted(old_exps - new_exps),
        section_deltas=section_deltas,
    )
