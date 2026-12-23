"""Pure-Python ELF32/ELF64 (LE/BE) binary forensic parser."""

from __future__ import annotations

import struct
from typing import Any

from ..models import (
    BinaryFormat,
    BinaryInfo,
    SectionInfo,
    SegmentInfo,
    SymbolInfo,
)
from ..utils import (
    align_up,
    chi_square_uniformity,
    dedupe_preserve_order,
    read_cstring,
    sha256_bytes,
    shannon_entropy,
    unpack_from_safe,
)

ELF_MAGIC = b"\x7fELF"

_E_TYPE = {
    0: "none",
    1: "relocatable",
    2: "executable",
    3: "shared_or_pie",
    4: "core",
}

_E_MACHINE = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
    247: "eBPF",
    258: "LoongArch",
}

_PT_NAMES = {
    0: "PT_NULL",
    1: "PT_LOAD",
    2: "PT_DYNAMIC",
    3: "PT_INTERP",
    4: "PT_NOTE",
    5: "PT_SHLIB",
    6: "PT_PHDR",
    7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME",
    0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO",
    0x6474E553: "PT_GNU_PROPERTY",
}

_SHT_NAMES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERSYM",
}

_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_RPATH = 15
_DT_SYMBOLIC = 16
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB

_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000

_PF_X = 0x1
_PF_W = 0x2
_PF_R = 0x4

_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4

_STB_NAMES = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}

_NT_GNU_BUILD_ID = 3
_NT_GNU_PROPERTY_TYPE_0 = 5
_GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
_GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002


def parse_elf(data: bytes, path: str = "<memory>") -> BinaryInfo:
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        raise ValueError("Not a valid ELF binary")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ValueError(f"Unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF endianness: {ei_data}")

    bits = 32 if ei_class == 1 else 64
    endian_prefix = "<" if ei_data == 1 else ">"
    endianness = "little" if ei_data == 1 else "big"
    warnings: list[str] = []

    if bits == 64:
        ehdr = unpack_from_safe(f"{endian_prefix}16sHHIQQQIHHHHHH", data, 0)
    else:
        ehdr = unpack_from_safe(f"{endian_prefix}16sHHIIIIIHHHHHH", data, 0)

    if ehdr is None:
        raise ValueError("Truncated ELF header")

    (
        _ident,
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = ehdr

    arch = _E_MACHINE.get(e_machine, f"machine_{e_machine}")
    raw_type = _E_TYPE.get(e_type, f"unknown_{e_type}")

    segments: list[SegmentInfo] = []
    interpreter = ""
    has_gnu_stack = False
    gnu_stack_exec = False
    has_relro = False
    note_ranges: list[tuple[int, int]] = []

    # Parse Program Headers
    ph_expected_size = 56 if bits == 64 else 32
    if e_phoff > 0 and e_phnum > 0:
        if e_phentsize < ph_expected_size:
            warnings.append(f"Unexpected phentsize {e_phentsize} < {ph_expected_size}")
        for idx in range(min(e_phnum, 1024)):
            off = e_phoff + idx * e_phentsize
            if bits == 64:
                ph = unpack_from_safe(f"{endian_prefix}IIQQQQQQ", data, off)
                if ph is None:
                    warnings.append(f"Truncated program header at index {idx}")
                    break
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = ph
            else:
                ph = unpack_from_safe(f"{endian_prefix}IIIIIIII", data, off)
                if ph is None:
                    warnings.append(f"Truncated program header at index {idx}")
                    break
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = ph

            seg_name = _PT_NAMES.get(p_type, f"PT_0x{p_type:x}")
            segments.append(
                SegmentInfo(
                    name=seg_name,
                    virtual_address=p_vaddr,
                    virtual_size=p_memsz,
                    file_offset=p_offset,
                    file_size=p_filesz,
                    flags=p_flags,
                    is_readable=bool(p_flags & _PF_R),
                    is_writable=bool(p_flags & _PF_W),
                    is_executable=bool(p_flags & _PF_X),
                )
            )
            if p_type == 3 and p_filesz > 0:  # PT_INTERP
                interpreter = read_cstring(data, p_offset, min(p_filesz, 512))
            elif p_type == 0x6474E551:  # PT_GNU_STACK
                has_gnu_stack = True
                gnu_stack_exec = bool(p_flags & _PF_X)
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                has_relro = True
            elif p_type == 4 and p_filesz > 0:  # PT_NOTE
                note_ranges.append((p_offset, p_filesz))

    # Parse Section Headers
    raw_sections: list[tuple[int, int, int, int, int, int, int, int, int]] = []
    sh_expected_size = 64 if bits == 64 else 40
    if e_shoff > 0 and e_shnum > 0:
        if e_shentsize < sh_expected_size:
            warnings.append(f"Unexpected shentsize {e_shentsize} < {sh_expected_size}")
        sh_fmt = f"{endian_prefix}IIQQQQIIQQ" if bits == 64 else f"{endian_prefix}IIIIIIIIII"
        for idx in range(min(e_shnum, 4096)):
            off = e_shoff + idx * e_shentsize
            sh = unpack_from_safe(sh_fmt, data, off)
            if sh is None:
                warnings.append(f"Truncated section header at index {idx}")
                break
            raw_sections.append(sh)  # type: ignore[arg-type]

    shstr_data = b""
    if 0 <= e_shstrndx < len(raw_sections):
        shstr_hdr = raw_sections[e_shstrndx]
        shstr_off, shstr_size = shstr_hdr[4], shstr_hdr[5]
        if shstr_off + shstr_size <= len(data):
            shstr_data = data[shstr_off : shstr_off + shstr_size]

    sections: list[SectionInfo] = []
    has_symtab = False
    has_debug = False
    for sh in raw_sections:
        sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _sh_link, _sh_info, _align, _entsize = sh
        sec_name = read_cstring(shstr_data, sh_name_idx, 256) if shstr_data else f"sec_{sh_name_idx}"
        sec_bytes = b""
        if sh_type != 8 and sh_size > 0 and sh_offset < len(data):
            sec_bytes = data[sh_offset : min(len(data), sh_offset + sh_size)]

        sec_entropy = shannon_entropy(sec_bytes) if sec_bytes else 0.0
        sec_chi2 = chi_square_uniformity(sec_bytes) if len(sec_bytes) >= 256 else 0.0
        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=sh_addr,
                virtual_size=sh_size,
                file_offset=sh_offset,
                raw_size=0 if sh_type == 8 else sh_size,
                flags=sh_flags,
                is_readable=bool(sh_flags & _SHF_ALLOC),
                is_writable=bool(sh_flags & _SHF_WRITE),
                is_executable=bool(sh_flags & _SHF_EXECINSTR),
                entropy=sec_entropy,
                chi_square=sec_chi2,
                section_type=_SHT_NAMES.get(sh_type, f"0x{sh_type:x}"),
            )
        )
        if sh_type == 2:
            has_symtab = True
        if sec_name.startswith(".debug_") or sec_name.startswith(".zdebug_"):
            has_debug = True
        if sh_type == 7 and sh_size > 0:
            note_ranges.append((sh_offset, sh_size))

    # Parse .dynamic (prefer SHT_DYNAMIC, fallback to PT_DYNAMIC)
    dyn_entries: list[tuple[int, int]] = []
    dyn_strtab = b""
    for idx, sh in enumerate(raw_sections):
        if sh[1] == 6:  # SHT_DYNAMIC
            dyn_off, dyn_size, dyn_link = sh[4], sh[5], sh[6]
            if 0 <= dyn_link < len(raw_sections):
                str_hdr = raw_sections[dyn_link]
                if str_hdr[4] + str_hdr[5] <= len(data):
                    dyn_strtab = data[str_hdr[4] : str_hdr[4] + str_hdr[5]]
            dyn_entries = _read_dynamic_entries(data, dyn_off, dyn_size, bits, endian_prefix)
            break

    if not dyn_entries:
        for seg in segments:
            if seg.name == "PT_DYNAMIC" and seg.file_size > 0:
                dyn_entries = _read_dynamic_entries(
                    data, seg.file_offset, seg.file_size, bits, endian_prefix
                )
                break

    # Resolve DT_STRTAB via PT_LOAD if SHT_DYNAMIC was stripped
    if not dyn_strtab and dyn_entries:
        for tag, val in dyn_entries:
            if tag == _DT_STRTAB:
                str_off = _vaddr_to_offset(segments, val)
                if str_off is not None and str_off < len(data):
                    dyn_strtab = data[str_off : min(len(data), str_off + 65536)]
                break

    libraries: list[str] = []
    rpaths: list[str] = []
    runpaths: list[str] = []
    bind_now = False
    has_pie_flag = False

    for tag, val in dyn_entries:
        if tag == _DT_NEEDED and dyn_strtab:
            lib = read_cstring(dyn_strtab, val, 512)
            if lib:
                libraries.append(lib)
        elif tag == _DT_RPATH and dyn_strtab:
            rp = read_cstring(dyn_strtab, val, 1024)
            rpaths.extend(p for p in rp.split(":") if p)
        elif tag == _DT_RUNPATH and dyn_strtab:
            rp = read_cstring(dyn_strtab, val, 1024)
            runpaths.extend(p for p in rp.split(":") if p)
        elif tag == _DT_BIND_NOW:
            bind_now = True
        elif tag == _DT_FLAGS and (val & _DF_BIND_NOW):
            bind_now = True
        elif tag == _DT_FLAGS_1:
            if val & _DF_1_NOW:
                bind_now = True
            if val & _DF_1_PIE:
                has_pie_flag = True

    # Parse Symbols (.dynsym and .symtab)
    imports: list[SymbolInfo] = []
    exports: list[SymbolInfo] = []
    all_symbols: list[SymbolInfo] = []
    seen_sym_keys: set[tuple[str, str]] = set()

    for sh in raw_sections:
        sh_type = sh[1]
        if sh_type not in (2, 11):  # SHT_SYMTAB or SHT_DYNSYM
            continue
        sym_off, sym_size, str_link, entsize = sh[4], sh[5], sh[6], sh[9]
        if entsize == 0:
            entsize = 24 if bits == 64 else 16
        if not (0 <= str_link < len(raw_sections)):
            continue
        str_hdr = raw_sections[str_link]
        if str_hdr[4] + str_hdr[5] > len(data):
            continue
        strtab = data[str_hdr[4] : str_hdr[4] + str_hdr[5]]

        count = min(sym_size // entsize, 50000)
        sym_fmt = f"{endian_prefix}IBBHQQ" if bits == 64 else f"{endian_prefix}IIIBBH"
        for i in range(count):
            rec = unpack_from_safe(sym_fmt, data, sym_off + i * entsize)
            if rec is None:
                break
            if bits == 64:
                st_name, st_info, _st_other, st_shndx, st_value, _st_size = rec
            else:
                st_name, st_value, _st_size, st_info, _st_other, st_shndx = rec
            name = read_cstring(strtab, st_name, 512)
            if not name:
                continue
            bind = _STB_NAMES.get(st_info >> 4, "OTHER")
            sym_type_num = st_info & 0xF
            if sym_type_num == 3:  # STT_SECTION
                continue

            if st_shndx == 0:
                kind = "import"
            elif bind in ("GLOBAL", "WEAK") and sh_type == 11:
                kind = "export"
            else:
                kind = "internal"

            key = (kind, name)
            if key in seen_sym_keys:
                continue
            seen_sym_keys.add(key)
            sym_obj = SymbolInfo(name=name, kind=kind, address=st_value, binding=bind)
            all_symbols.append(sym_obj)
            if kind == "import":
                imports.append(sym_obj)
            elif kind == "export":
                exports.append(sym_obj)

    # Parse GNU Notes (Build-ID, CET/BTI/PAC)
    build_id, cfi_features = _parse_gnu_notes(data, note_ranges, bits, endian_prefix)

    # Determine effective binary_type
    if e_type == 3:
        if has_pie_flag or bool(interpreter):
            binary_type = "pie_executable"
        else:
            binary_type = "shared_library"
    else:
        binary_type = raw_type

    if has_relro and bind_now:
        relro_mode = "full"
    elif has_relro:
        relro_mode = "partial"
    else:
        relro_mode = "none"

    import_names = {s.name for s in imports}
    all_sym_names = {s.name for s in all_symbols}
    has_canary = any(
        sym in all_sym_names
        for sym in ("__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie")
    )

    hardening_flags: dict[str, Any] = {
        "has_gnu_stack": has_gnu_stack,
        "nx": (not gnu_stack_exec) if has_gnu_stack else None,
        "pie": binary_type == "pie_executable",
        "is_shared_library": binary_type == "shared_library",
        "relro": relro_mode,
        "stack_canary": has_canary,
        "fortify_symbols": sorted(n for n in import_names if n.endswith("_chk") and n.startswith("__")),
        "cfi": cfi_features,
    }

    is_stripped = (not has_symtab) if raw_sections else None

    return BinaryInfo(
        path=path,
        file_size=len(data),
        sha256=sha256_bytes(data),
        format=BinaryFormat.ELF,
        arch=arch,
        bits=bits,
        endianness=endianness,
        binary_type=binary_type,
        entry_point=e_entry,
        overall_entropy=shannon_entropy(data),
        sections=sections,
        segments=segments,
        imports=imports,
        exports=exports,
        symbols=all_symbols,
        libraries=dedupe_preserve_order(libraries),
        rpaths=dedupe_preserve_order(rpaths),
        runpaths=dedupe_preserve_order(runpaths),
        interpreter=interpreter,
        build_id=build_id,
        has_signature=False,
        is_stripped=is_stripped,
        has_debug_info=has_debug,
        cfi_features=cfi_features,
        hardening_flags=hardening_flags,
        metadata={"e_type": e_type, "e_machine": e_machine},
        parse_warnings=warnings,
    )


def _read_dynamic_entries(
    data: bytes, offset: int, size: int, bits: int, endian_prefix: str
) -> list[tuple[int, int]]:
    fmt = f"{endian_prefix}qQ" if bits == 64 else f"{endian_prefix}iI"
    entsize = 16 if bits == 64 else 8
    entries: list[tuple[int, int]] = []
    max_items = min(size // entsize, 4096)
    for idx in range(max_items):
        rec = unpack_from_safe(fmt, data, offset + idx * entsize)
        if rec is None:
            break
        d_tag, d_val = rec
        if d_tag == 0:
            break
        entries.append((d_tag, d_val))
    return entries


def _vaddr_to_offset(segments: list[SegmentInfo], vaddr: int) -> int | None:
    for seg in segments:
        if seg.name == "PT_LOAD":
            if seg.virtual_address <= vaddr < seg.virtual_address + seg.file_size:
                return seg.file_offset + (vaddr - seg.virtual_address)
    return None


def _parse_gnu_notes(
    data: bytes,
    note_ranges: list[tuple[int, int]],
    bits: int,
    endian_prefix: str,
) -> tuple[str, list[str]]:
    build_id = ""
    cfi_features: list[str] = []
    seen_ranges: set[tuple[int, int]] = set()
    prop_align = 8 if bits == 64 else 4

    for start, size in note_ranges:
        if (start, size) in seen_ranges or start < 0 or size <= 0:
            continue
        seen_ranges.add((start, size))
        end = min(len(data), start + size)
        pos = start
        while pos + 12 <= end:
            hdr = unpack_from_safe(f"{endian_prefix}III", data, pos)
            if hdr is None:
                break
            namesz, descsz, ntype = hdr
            pos += 12
            name_end = pos + align_up(namesz, 4)
            desc_start = name_end
            desc_end = desc_start + align_up(descsz, 4)
            if desc_end > end or namesz > 1024 or descsz > 65536:
                break
            name = data[pos : pos + namesz].rstrip(b"\x00").decode("ascii", errors="replace")
            desc = data[desc_start : desc_start + descsz]
            pos = desc_end

            if name == "GNU" and ntype == _NT_GNU_BUILD_ID and desc:
                build_id = desc.hex()
            elif name == "GNU" and ntype == _NT_GNU_PROPERTY_TYPE_0:
                cfi_features.extend(_parse_gnu_properties(desc, prop_align, endian_prefix))

    return build_id, dedupe_preserve_order(cfi_features)


def _parse_gnu_properties(desc: bytes, align: int, endian_prefix: str) -> list[str]:
    features: list[str] = []
    pos = 0
    while pos + 8 <= len(desc):
        hdr = unpack_from_safe(f"{endian_prefix}II", desc, pos)
        if hdr is None:
            break
        pr_type, pr_datasz = hdr
        pos += 8
        if pos + pr_datasz > len(desc):
            break
        if pr_datasz >= 4:
            (val,) = struct.unpack_from(f"{endian_prefix}I", desc, pos)
            if pr_type == _GNU_PROPERTY_X86_FEATURE_1_AND:
                if val & 0x1:
                    features.append("CET_IBT")
                if val & 0x2:
                    features.append("CET_SHSTK")
            elif pr_type == _GNU_PROPERTY_AARCH64_FEATURE_1_AND:
                if val & 0x1:
                    features.append("AARCH64_BTI")
                if val & 0x2:
                    features.append("AARCH64_PAC")
        pos += align_up(pr_datasz, align)
    return features
