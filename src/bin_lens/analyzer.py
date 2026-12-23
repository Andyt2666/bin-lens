"""Cross-format hardening scorecard and forensic/security rules engine."""

from __future__ import annotations

import re
from typing import Iterable

from .models import (
    AuditReport,
    BinaryFormat,
    BinaryInfo,
    ControlStatus,
    Finding,
    HardeningControl,
    HardeningScorecard,
    Severity,
)
from .utils import extract_strings

_BANNED_APIS: dict[str, tuple[Severity, str]] = {
    "gets": (Severity.HIGH, "Unbounded stack buffer read; replace with fgets()."),
    "_gets": (Severity.HIGH, "Unbounded stack buffer read; replace with fgets()."),
    "strcpy": (Severity.MEDIUM, "No bounds checking; prefer strlcpy(), snprintf(), or bounded memcpy."),
    "_strcpy": (Severity.MEDIUM, "No bounds checking; prefer strlcpy(), snprintf(), or bounded memcpy."),
    "strcat": (Severity.MEDIUM, "No bounds checking; prefer strlcat() or snprintf()."),
    "_strcat": (Severity.MEDIUM, "No bounds checking; prefer strlcat() or snprintf()."),
    "sprintf": (Severity.MEDIUM, "Potential buffer overflow; replace with snprintf()."),
    "_sprintf": (Severity.MEDIUM, "Potential buffer overflow; replace with snprintf()."),
    "vsprintf": (Severity.MEDIUM, "Potential buffer overflow; replace with vsnprintf()."),
    "mktemp": (Severity.MEDIUM, "Predictable temporary filename race (TOCTOU); use mkstemp()."),
    "tmpnam": (Severity.MEDIUM, "Predictable temporary filename race (TOCTOU); use mkstemp()."),
    "system": (Severity.MEDIUM, "Invokes shell command interpreter; use execve/posix_spawn with argv."),
    "_system": (Severity.MEDIUM, "Invokes shell command interpreter; use execve/posix_spawn with argv."),
    "popen": (Severity.LOW, "Invokes shell command interpreter; avoid untrusted input."),
    "WinExec": (Severity.MEDIUM, "Legacy command execution API; prefer CreateProcessW with explicit path."),
    "ShellExecuteA": (Severity.LOW, "Shell execution API; validate target and avoid untrusted URIs/args."),
}

_PACKER_SECTION_NAMES = {
    "UPX0",
    "UPX1",
    "UPX2",
    ".aspack",
    ".adata",
    ".vmp0",
    ".vmp1",
    ".themida",
    ".enigma1",
    ".nsp0",
    ".petite",
}

_INJECTION_APIS = {
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
}

_LOCAL_USER_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\[^\\]+\\|/Users/[^/]+/|/home/[^/]+/)",
    re.IGNORECASE,
)


def analyze_binary(
    binary: BinaryInfo,
    raw_bytes: bytes | None = None,
    include_strings: bool = False,
    min_string_len: int = 5,
) -> AuditReport:
    if binary.format == BinaryFormat.FAT_MACH_O and binary.slices:
        slice_reports = [analyze_binary(sl) for sl in binary.slices]
        worst_score = min(sr.scorecard.score for sr in slice_reports)
        controls = [
            HardeningControl(
                name="Universal Slices",
                status=ControlStatus.ENABLED,
                detail=f"{len(slice_reports)} architecture slice(s): {binary.arch}",
            ),
            HardeningControl(
                name="Code Signature",
                status=ControlStatus.ENABLED if binary.has_signature else ControlStatus.DISABLED,
                detail="All slices signed" if binary.has_signature else "One or more slices unsigned",
            ),
        ]
        merged_findings: list[Finding] = []
        for sr in slice_reports:
            for f in sr.findings:
                merged_findings.append(
                    Finding(
                        rule_id=f.rule_id,
                        title=f.title,
                        severity=f.severity,
                        category=f.category,
                        message=f"[{sr.binary.arch}] {f.message}",
                        evidence=f.evidence,
                        remediation=f.remediation,
                        location=sr.binary.path,
                    )
                )
        scorecard = HardeningScorecard(
            score=worst_score,
            grade=_score_to_grade(worst_score),
            controls=controls,
        )
        strings = (
            extract_strings(raw_bytes, min_len=min_string_len)
            if include_strings and raw_bytes is not None
            else []
        )
        return AuditReport(
            binary=binary,
            scorecard=scorecard,
            findings=merged_findings,
            strings=strings,
            slice_reports=slice_reports,
        )

    scorecard = _compute_scorecard(binary)
    findings = _run_rules(binary, scorecard)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    strings = (
        extract_strings(raw_bytes, min_len=min_string_len)
        if include_strings and raw_bytes is not None
        else []
    )
    return AuditReport(
        binary=binary,
        scorecard=scorecard,
        findings=findings,
        strings=strings,
    )


def _compute_scorecard(binary: BinaryInfo) -> HardeningScorecard:
    flags = binary.hardening_flags
    controls: list[HardeningControl] = []

    if binary.format == BinaryFormat.ELF:
        nx = flags.get("nx")
        controls.append(
            HardeningControl(
                name="NX / DEP",
                status=(
                    ControlStatus.ENABLED
                    if nx is True
                    else (ControlStatus.DISABLED if nx is False else ControlStatus.UNKNOWN)
                ),
                detail="Non-executable PT_GNU_STACK"
                if nx is True
                else ("Executable stack (PF_X)" if nx is False else "PT_GNU_STACK header absent"),
            )
        )

        is_reloc = binary.binary_type == "relocatable"
        if is_reloc:
            pie_status = ControlStatus.NOT_APPLICABLE
            pie_detail = "Relocatable object file (ET_REL)"
        elif flags.get("pie"):
            pie_status = ControlStatus.ENABLED
            pie_detail = "Position-independent executable (ET_DYN + PIE)"
        elif flags.get("is_shared_library"):
            pie_status = ControlStatus.ENABLED
            pie_detail = "Shared library (ASLR-compatible ET_DYN)"
        else:
            pie_status = ControlStatus.DISABLED
            pie_detail = "Fixed-address ET_EXEC executable"
        controls.append(HardeningControl(name="PIE / ASLR", status=pie_status, detail=pie_detail))

        relro = flags.get("relro", "none")
        relro_status = (
            ControlStatus.ENABLED
            if relro == "full"
            else (ControlStatus.PARTIAL if relro == "partial" else ControlStatus.DISABLED)
        )
        controls.append(
            HardeningControl(
                name="RELRO",
                status=relro_status,
                detail=f"RELRO mode: {relro}",
            )
        )

        canary = bool(flags.get("stack_canary"))
        controls.append(
            HardeningControl(
                name="Stack Canary",
                status=ControlStatus.ENABLED if canary else ControlStatus.DISABLED,
                detail="__stack_chk_fail present" if canary else "No __stack_chk_fail symbol found",
            )
        )

        fortify_syms = flags.get("fortify_symbols", [])
        controls.append(
            HardeningControl(
                name="FORTIFY_SOURCE",
                status=ControlStatus.ENABLED if fortify_syms else ControlStatus.UNKNOWN,
                detail=(
                    f"{len(fortify_syms)} fortified *_chk symbol(s)"
                    if fortify_syms
                    else "No *_chk fortified imports detected"
                ),
            )
        )

        cfi = binary.cfi_features
        controls.append(
            HardeningControl(
                name="CFI (CET/BTI/PAC)",
                status=ControlStatus.ENABLED if cfi else ControlStatus.DISABLED,
                detail=", ".join(cfi) if cfi else "No GNU property CFI features",
            )
        )

    elif binary.format == BinaryFormat.PE:
        nx = bool(flags.get("nx"))
        controls.append(
            HardeningControl(
                name="NX / DEP",
                status=ControlStatus.ENABLED if nx else ControlStatus.DISABLED,
                detail="IMAGE_DLLCHARACTERISTICS_NX_COMPAT set" if nx else "NX_COMPAT flag missing",
            )
        )

        aslr = bool(flags.get("aslr"))
        he_va = bool(flags.get("high_entropy_va"))
        if aslr and (binary.bits == 32 or he_va):
            aslr_status = ControlStatus.ENABLED
            aslr_detail = "DYNAMIC_BASE + HIGH_ENTROPY_VA" if binary.bits == 64 else "DYNAMIC_BASE (32-bit)"
        elif aslr:
            aslr_status = ControlStatus.PARTIAL
            aslr_detail = "DYNAMIC_BASE set, missing HIGH_ENTROPY_VA on 64-bit PE"
        else:
            aslr_status = ControlStatus.DISABLED
            aslr_detail = "ASLR disabled or relocations stripped"
        controls.append(HardeningControl(name="PIE / ASLR", status=aslr_status, detail=aslr_detail))

        cfg = bool(flags.get("cfg"))
        controls.append(
            HardeningControl(
                name="Control Flow Guard",
                status=ControlStatus.ENABLED if cfg else ControlStatus.DISABLED,
                detail="IMAGE_DLLCHARACTERISTICS_GUARD_CF set" if cfg else "GUARD_CF not enabled",
            )
        )

        canary = bool(flags.get("stack_canary"))
        controls.append(
            HardeningControl(
                name="Stack Canary (/GS)",
                status=ControlStatus.ENABLED if canary else ControlStatus.DISABLED,
                detail="Security cookie detected" if canary else "No /GS security cookie symbol or LoadConfig",
            )
        )

        controls.append(
            HardeningControl(
                name="Authenticode",
                status=ControlStatus.ENABLED if binary.has_signature else ControlStatus.DISABLED,
                detail=(
                    f"Embedded certificate table ({binary.signature_size} bytes)"
                    if binary.has_signature
                    else "Binary is unsigned"
                ),
            )
        )

    elif binary.format == BinaryFormat.MACH_O:
        nx = bool(flags.get("nx"))
        controls.append(
            HardeningControl(
                name="NX / DEP",
                status=ControlStatus.ENABLED if nx else ControlStatus.DISABLED,
                detail="Non-executable stack" if nx else "MH_ALLOW_STACK_EXECUTION set",
            )
        )

        is_exec = binary.binary_type == "executable"
        pie = bool(flags.get("pie"))
        if not is_exec:
            pie_status = ControlStatus.ENABLED if binary.binary_type in ("shared_library", "bundle") else ControlStatus.NOT_APPLICABLE
            pie_detail = f"Mach-O {binary.binary_type}"
        else:
            pie_status = ControlStatus.ENABLED if pie else ControlStatus.DISABLED
            pie_detail = "MH_PIE set" if pie else "MH_PIE missing on executable"
        controls.append(HardeningControl(name="PIE / ASLR", status=pie_status, detail=pie_detail))

        canary = bool(flags.get("stack_canary"))
        controls.append(
            HardeningControl(
                name="Stack Canary",
                status=ControlStatus.ENABLED if canary else ControlStatus.DISABLED,
                detail="___stack_chk_fail present" if canary else "No ___stack_chk_fail symbol found",
            )
        )

        controls.append(
            HardeningControl(
                name="Code Signature",
                status=ControlStatus.ENABLED if binary.has_signature else ControlStatus.DISABLED,
                detail=(
                    f"LC_CODE_SIGNATURE ({binary.signature_size} bytes)"
                    if binary.has_signature
                    else "No LC_CODE_SIGNATURE command"
                ),
            )
        )

        controls.append(
            HardeningControl(
                name="Hardened Heap",
                status=ControlStatus.ENABLED if flags.get("no_heap_exec") else ControlStatus.DISABLED,
                detail="MH_NO_HEAP_EXECUTION set" if flags.get("no_heap_exec") else "MH_NO_HEAP_EXECUTION not set",
            )
        )

    score = _calculate_numeric_score(controls)
    return HardeningScorecard(score=score, grade=_score_to_grade(score), controls=controls)


def _calculate_numeric_score(controls: list[HardeningControl]) -> int:
    applicable = [
        c for c in controls if c.status not in (ControlStatus.NOT_APPLICABLE, ControlStatus.UNKNOWN)
    ]
    if not applicable:
        return 100
    total_points = 0.0
    for c in applicable:
        if c.status == ControlStatus.ENABLED:
            total_points += 1.0
        elif c.status == ControlStatus.PARTIAL:
            total_points += 0.5
    return max(0, min(100, round((total_points / len(applicable)) * 100)))


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _run_rules(binary: BinaryInfo, scorecard: HardeningScorecard) -> list[Finding]:
    findings: list[Finding] = []
    flags = binary.hardening_flags

    # 1. NX / Executable Stack
    nx_ctrl = scorecard.get_control("NX / DEP")
    if nx_ctrl and nx_ctrl.status == ControlStatus.DISABLED:
        findings.append(
            Finding(
                rule_id="BIN-HARD-001",
                title="Executable Stack / NX Disabled",
                severity=Severity.HIGH,
                category="hardening",
                message="Stack memory is marked executable or DEP/NX is disabled.",
                evidence=nx_ctrl.detail,
                remediation="Compile/link with -Wl,-z,noexecstack (ELF), /NXCOMPAT (PE), or remove -allow_stack_execution (Mach-O).",
                location=binary.path,
            )
        )

    # 2. PIE / ASLR
    pie_ctrl = scorecard.get_control("PIE / ASLR")
    if pie_ctrl and pie_ctrl.status == ControlStatus.DISABLED:
        findings.append(
            Finding(
                rule_id="BIN-HARD-002",
                title="PIE / ASLR Disabled",
                severity=Severity.HIGH,
                category="hardening",
                message="Binary loads at a fixed base address, weakening exploitation defenses.",
                evidence=pie_ctrl.detail,
                remediation="Build with -fPIE -pie (ELF), /DYNAMICBASE without /FIXED (PE), or -Wl,-pie (Mach-O).",
                location=binary.path,
            )
        )
    elif pie_ctrl and pie_ctrl.status == ControlStatus.PARTIAL and binary.format == BinaryFormat.PE:
        findings.append(
            Finding(
                rule_id="BIN-HARD-006",
                title="Missing 64-bit High-Entropy ASLR",
                severity=Severity.LOW,
                category="hardening",
                message="64-bit PE enables DYNAMIC_BASE without HIGH_ENTROPY_VA.",
                evidence=pie_ctrl.detail,
                remediation="Link with /HIGHENTROPYVA alongside /DYNAMICBASE.",
                location=binary.path,
            )
        )

    # 3. ELF RELRO
    if binary.format == BinaryFormat.ELF and binary.binary_type != "relocatable":
        relro = flags.get("relro", "none")
        if relro == "none":
            findings.append(
                Finding(
                    rule_id="BIN-HARD-003",
                    title="RELRO Disabled",
                    severity=Severity.HIGH,
                    category="hardening",
                    message="GOT/PLT entries remain writable at runtime, enabling GOT-overwrite attacks.",
                    evidence="No PT_GNU_RELRO segment found.",
                    remediation="Link with -Wl,-z,relro,-z,now for Full RELRO.",
                    location=binary.path,
                )
            )
        elif relro == "partial":
            findings.append(
                Finding(
                    rule_id="BIN-HARD-003",
                    title="Partial RELRO Only (Lazy Binding)",
                    severity=Severity.MEDIUM,
                    category="hardening",
                    message="PT_GNU_RELRO is present without BIND_NOW, leaving .got.plt writable.",
                    evidence="PT_GNU_RELRO present; DT_BIND_NOW / DF_1_NOW absent.",
                    remediation="Link with -Wl,-z,relro,-z,now for Full RELRO.",
                    location=binary.path,
                )
            )

    # 4. Stack Canary
    canary_ctrl = scorecard.get_control("Stack Canary") or scorecard.get_control("Stack Canary (/GS)")
    if canary_ctrl and canary_ctrl.status == ControlStatus.DISABLED and binary.binary_type != "relocatable":
        findings.append(
            Finding(
                rule_id="BIN-HARD-004",
                title="No Stack Canary Detected",
                severity=Severity.MEDIUM,
                category="hardening",
                message="No stack-smashing protection canary symbol or security cookie was detected.",
                evidence=canary_ctrl.detail,
                remediation="Compile with -fstack-protector-strong (GCC/Clang) or /GS (MSVC).",
                location=binary.path,
            )
        )

    # 5. Control-Flow Integrity
    if binary.format == BinaryFormat.PE and not flags.get("cfg"):
        findings.append(
            Finding(
                rule_id="BIN-HARD-005",
                title="Control Flow Guard (CFG) Disabled",
                severity=Severity.MEDIUM,
                category="hardening",
                message="PE lacks IMAGE_DLLCHARACTERISTICS_GUARD_CF indirect-call validation.",
                evidence="DllCharacteristics missing GUARD_CF (0x4000).",
                remediation="Compile and link with /guard:cf.",
                location=binary.path,
            )
        )
    elif binary.format == BinaryFormat.ELF and binary.arch in ("x86_64", "AArch64") and not binary.cfi_features:
        findings.append(
            Finding(
                rule_id="BIN-HARD-005",
                title="Hardware CFI (CET / BTI / PAC) Not Enabled",
                severity=Severity.INFO,
                category="hardening",
                message=f"No hardware CFI GNU property notes detected for {binary.arch}.",
                evidence="NT_GNU_PROPERTY_TYPE_0 missing CET/BTI/PAC feature bits.",
                remediation="Consider -fcf-protection=full (x86_64) or -mbranch-protection=standard (AArch64).",
                location=binary.path,
            )
        )

    # 6. Code Signing (PE / Mach-O)
    if binary.format in (BinaryFormat.PE, BinaryFormat.MACH_O) and not binary.has_signature:
        findings.append(
            Finding(
                rule_id="BIN-HARD-007",
                title="Unsigned Binary",
                severity=Severity.LOW,
                category="supply_chain",
                message="Binary does not contain an embedded Authenticode or Mach-O code signature.",
                evidence="Security directory / LC_CODE_SIGNATURE absent.",
                remediation="Sign release artifacts with signtool (PE) or codesign (Mach-O).",
                location=binary.path,
            )
        )

    # 7. RWX Sections or Segments (W^X violation)
    rwx_items: list[str] = []
    for sec in binary.sections:
        if sec.is_writable and sec.is_executable:
            rwx_items.append(f"section {sec.name} ({sec.perm_string})")
    for seg in binary.segments:
        if seg.is_writable and seg.is_executable:
            rwx_items.append(f"segment {seg.name} ({seg.perm_string})")
    if rwx_items:
        findings.append(
            Finding(
                rule_id="BIN-MEM-001",
                title="Writable & Executable (RWX) Memory Region",
                severity=Severity.CRITICAL,
                category="memory_safety",
                message="Binary defines memory regions that are simultaneously writable and executable (violates W^X).",
                evidence="; ".join(rwx_items[:6]),
                remediation="Separate code (.text) and writable data (.data) sections; eliminate RWX permissions.",
                location=binary.path,
            )
        )

    # 8. Insecure RPATH / RUNPATH
    insecure_rpaths: list[str] = []
    for rp in binary.rpaths + binary.runpaths:
        stripped = rp.strip()
        if (
            stripped in ("", ".", "./")
            or stripped.startswith("./")
            or stripped.startswith("../")
            or not (stripped.startswith("/") or stripped.startswith("$ORIGIN") or stripped.startswith("@"))
            or stripped.startswith(("/tmp", "/var/tmp", "/dev/shm"))
        ):
            insecure_rpaths.append(rp)
    if insecure_rpaths:
        findings.append(
            Finding(
                rule_id="BIN-RPATH-001",
                title="Insecure RPATH / RUNPATH Search Path",
                severity=Severity.HIGH,
                category="supply_chain",
                message="Relative or world-writable RPATH/RUNPATH enables shared-library hijacking.",
                evidence=", ".join(insecure_rpaths),
                remediation="Remove relative or /tmp paths; use absolute system paths or strictly anchored $ORIGIN/@loader_path.",
                location=binary.path,
            )
        )
    elif binary.rpaths and not binary.runpaths and binary.format == BinaryFormat.ELF:
        findings.append(
            Finding(
                rule_id="BIN-RPATH-002",
                title="Legacy DT_RPATH Used Instead of DT_RUNPATH",
                severity=Severity.LOW,
                category="supply_chain",
                message="DT_RPATH takes precedence over LD_LIBRARY_PATH and cannot be overridden safely.",
                evidence=", ".join(binary.rpaths),
                remediation="Link with --enable-new-dtags so DT_RUNPATH is emitted instead of DT_RPATH.",
                location=binary.path,
            )
        )

    # 9. Banned / High-Risk C APIs
    import_names = [s.name for s in binary.imports]
    hit_banned: list[tuple[str, Severity, str]] = []
    seen_banned: set[str] = set()
    for imp in import_names:
        if imp in _BANNED_APIS and imp not in seen_banned:
            seen_banned.add(imp)
            sev, advice = _BANNED_APIS[imp]
            hit_banned.append((imp, sev, advice))
    if hit_banned:
        worst = max(hit_banned, key=lambda x: x[1].rank)
        findings.append(
            Finding(
                rule_id="BIN-API-001",
                title="Unsafe / Legacy C API Imports",
                severity=worst[1],
                category="api_safety",
                message=f"Imports {len(hit_banned)} unsafe or legacy C function(s): {', '.join(h[0] for h in hit_banned[:8])}.",
                evidence="; ".join(f"{name}: {advice}" for name, _s, advice in hit_banned[:4]),
                remediation="Replace unbounded string/shell APIs with bounded, non-shell equivalents.",
                location=binary.path,
            )
        )

    # 10. Process-Injection / Anti-Analysis API Combination
    injection_hits = sorted(set(import_names) & _INJECTION_APIS)
    if len(injection_hits) >= 2:
        findings.append(
            Finding(
                rule_id="BIN-API-002",
                title="Process-Injection / Dynamic Memory Protection APIs",
                severity=Severity.MEDIUM,
                category="forensics",
                message="Binary imports multiple memory-allocation/injection primitives often scrutinized by EDRs.",
                evidence=", ".join(injection_hits),
                remediation="Verify legitimate necessity (JIT/runtime) and ensure strict bounds & W^X transitions.",
                location=binary.path,
            )
        )

    # 11. PE TLS Callbacks
    if binary.tls_callback_count > 0:
        findings.append(
            Finding(
                rule_id="BIN-FORENSIC-001",
                title="PE TLS Callbacks Present",
                severity=Severity.HIGH,
                category="forensics",
                message=f"PE defines {binary.tls_callback_count} TLS callback(s) that execute prior to the main entry point.",
                evidence=f"tls_callback_count={binary.tls_callback_count}",
                remediation="Inspect TLS callback code for anti-debug or pre-main initialization hooks.",
                location=binary.path,
            )
        )

    # 12. High Entropy / Packer Signals
    packed_sections: list[str] = []
    for sec in binary.sections:
        if sec.name in _PACKER_SECTION_NAMES:
            packed_sections.append(f"{sec.name} (packer signature)")
        elif sec.raw_size >= 512 and sec.entropy >= 7.2:
            packed_sections.append(f"{sec.name} (entropy={sec.entropy:.2f})")
    if packed_sections:
        findings.append(
            Finding(
                rule_id="BIN-FORENSIC-002",
                title="High-Entropy or Packed Section Detected",
                severity=Severity.HIGH,
                category="forensics",
                message="One or more sections exhibit packer signatures or near-random entropy (>= 7.2 bits/byte).",
                evidence=", ".join(packed_sections[:6]),
                remediation="Verify whether binary is packed/obfuscated or embeds compressed/encrypted blobs.",
                location=binary.path,
            )
        )

    # 13. PE Rich Header Checksum Tampering
    if binary.rich_checksum_valid is False:
        findings.append(
            Finding(
                rule_id="BIN-FORENSIC-003",
                title="PE Rich Header Checksum Mismatch",
                severity=Severity.MEDIUM,
                category="forensics",
                message="Decoded Rich Header XOR key does not match computed checksum (possible tampering).",
                evidence=f"{len(binary.rich_entries)} Rich entries present with invalid checksum",
                remediation="Inspect build provenance; tampering with the Rich header can indicate post-link patching.",
                location=binary.path,
            )
        )

    # 14. VirtualSize >> RawSize Stub Anomaly (PE)
    if binary.format == BinaryFormat.PE:
        hollow_secs = [
            f"{s.name} (vsize={s.virtual_size}, raw={s.raw_size})"
            for s in binary.sections
            if s.raw_size > 0 and s.virtual_size > max(s.raw_size * 4, s.raw_size + 65536)
        ]
        if hollow_secs:
            findings.append(
                Finding(
                    rule_id="BIN-FORENSIC-004",
                    title="Large VirtualSize vs RawSize Discrepancy",
                    severity=Severity.LOW,
                    category="forensics",
                    message="Section virtual size vastly exceeds on-disk raw size (typical of packers or large zeroed buffers).",
                    evidence=", ".join(hollow_secs),
                    remediation="Inspect section contents and initialization behavior.",
                    location=binary.path,
                )
            )

    # 15. Build Path / Debug Info Leaks
    if binary.pdb_path and _LOCAL_USER_PATH_RE.search(binary.pdb_path):
        findings.append(
            Finding(
                rule_id="BIN-PRIV-001",
                title="Local Build Path / Username Leak in PDB Path",
                severity=Severity.LOW,
                category="hygiene",
                message="Embedded CodeView PDB path exposes local filesystem username or build directory.",
                evidence=binary.pdb_path,
                remediation="Link with /PDBALTPATH:%_PDB% or deterministic build path mapping.",
                location=binary.path,
            )
        )
    elif binary.has_debug_info:
        findings.append(
            Finding(
                rule_id="BIN-PRIV-002",
                title="Unstripped Debug Metadata Present",
                severity=Severity.INFO,
                category="hygiene",
                message="Binary retains DWARF debug sections or unstripped symbol metadata.",
                evidence="DWARF/PDB debug metadata detected",
                remediation="Split debug symbols into separate .debug/.pdb artifacts before production release.",
                location=binary.path,
            )
        )

    return findings


def summarize_scan(reports: Iterable[AuditReport]) -> dict[str, object]:
    items = list(reports)
    by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}
    for rep in items:
        for f in rep.findings:
            by_severity[f.severity.value] += 1
    avg_score = round(sum(r.scorecard.score for r in items) / len(items), 1) if items else 0.0
    return {
        "scanned_files": len(items),
        "average_hardening_score": avg_score,
        "findings_by_severity": by_severity,
    }
