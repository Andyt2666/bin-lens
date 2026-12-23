"""Pure-Python PE32/PE32+ (Windows .exe/.dll/.sys) binary forensic parser."""

from __future__ import annotations

import struct
from typing import Any

from ..models import (
    BinaryFormat,
    BinaryInfo,
    RichEntry,
    SectionInfo,
    SymbolInfo,
)
from ..utils import (
    chi_square_uniformity,
    dedupe_preserve_order,
    read_cstring,
    sha256_bytes,
    shannon_entropy,
    unpack_from_safe,
)

_MACHINE_NAMES = {
    0x014C: ("x86", 32),
    0x8664: ("x86_64", 64),
    0x01C0: ("ARM", 32),
    0x01C4: ("ARMv7", 32),
    0xAA64: ("AArch64", 64),
}

_SUBSYSTEM_NAMES = {
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    5: "os2_cui",
    7: "posix_cui",
    9: "windows_ce_gui",
    10: "efi_application",
    16: "windows_boot_application",
}

_IMAGE_FILE_RELOCS_STRIPPED = 0x0001
_IMAGE_FILE_DLL = 0x2000

_DLL_CHAR_HIGH_ENTROPY_VA = 0x0020
_DLL_CHAR_DYNAMIC_BASE = 0x0040
_DLL_CHAR_FORCE_INTEGRITY = 0x0080
_DLL_CHAR_NX_COMPAT = 0x0100
_DLL_CHAR_NO_SEH = 0x0400
_DLL_CHAR_APPCONTAINER = 0x1000
_DLL_CHAR_GUARD_CF = 0x4000

_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_READ = 0x40000000
_SCN_MEM_WRITE = 0x80000000

_RICH_PROD_NAMES = {
    0x0000: "Unknown",
    0x0001: "Import0",
    0x0004: "Linker",
    0x005D: "MASM",
    0x0060: "C/C++ Compiler",
    0x00FF: "C/C++ (VS2015+)",
    0x0103: "Linker (VS2017+)",
    0x0104: "C Compiler (VS2017+)",
    0x0105: "C++ Compiler (VS2017+)",
    0x010A: "Linker (VS2019/2022)",
}


def parse_pe(data: bytes, path: str = "<memory>") -> BinaryInfo:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE binary")

    lfanew_rec = unpack_from_safe("<I", data, 0x3C)
    if lfanew_rec is None:
        raise ValueError("Truncated DOS header")
    e_lfanew = lfanew_rec[0]

    if e_lfanew < 64 or e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature at e_lfanew")

    warnings: list[str] = []

    # Rich Header (between DOS stub 0x80 and e_lfanew)
    rich_entries, rich_checksum_valid = _parse_rich_header(data, e_lfanew)

    # COFF File Header (20 bytes)
    coff_off = e_lfanew + 4
    coff = unpack_from_safe("<HHIIIHH", data, coff_off)
    if coff is None:
        raise ValueError("Truncated COFF header")
    (
        machine,
        num_sections,
        time_date_stamp,
        ptr_symtab,
        num_symbols,
        size_opt_header,
        characteristics,
    ) = coff

    arch, default_bits = _MACHINE_NAMES.get(machine, (f"machine_0x{machine:x}", 32))
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        raise ValueError("Truncated Optional Header")

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x10B:
        bits = 32
    elif opt_magic == 0x20B:
        bits = 64
    else:
        bits = default_bits
        warnings.append(f"Unknown OptionalHeader Magic 0x{opt_magic:x}")

    entry_point = 0
    image_base = 0
    subsystem = 0
    dll_characteristics = 0
    data_dirs: list[tuple[int, int]] = []

    if bits == 32:
        opt_fixed = unpack_from_safe("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", data, opt_off)
        if opt_fixed is not None:
            entry_point = opt_fixed[6]
            image_base = opt_fixed[9]
            subsystem = opt_fixed[22]
            dll_characteristics = opt_fixed[23]
            num_rva_sizes = min(opt_fixed[29], 16)
            dd_off = opt_off + 96
            for i in range(num_rva_sizes):
                dd = unpack_from_safe("<II", data, dd_off + i * 8)
                if dd is None:
                    break
                data_dirs.append(dd)  # type: ignore[arg-type]
    else:
        opt_fixed = unpack_from_safe("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", data, opt_off)
        if opt_fixed is not None:
            entry_point = opt_fixed[6]
            image_base = opt_fixed[8]
            subsystem = opt_fixed[21]
            dll_characteristics = opt_fixed[22]
            num_rva_sizes = min(opt_fixed[28], 16)
            dd_off = opt_off + 112
            for i in range(num_rva_sizes):
                dd = unpack_from_safe("<II", data, dd_off + i * 8)
                if dd is None:
                    break
                data_dirs.append(dd)  # type: ignore[arg-type]

    # Section Table
    sec_table_off = opt_off + size_opt_header
    sections: list[SectionInfo] = []
    for idx in range(min(num_sections, 256)):
        sh = unpack_from_safe("<8sIIIIIIHHI", data, sec_table_off + idx * 40)
        if sh is None:
            warnings.append(f"Truncated section header at index {idx}")
            break
        raw_name, vsize, vaddr, raw_size, ptr_raw, _ptr_rel, _ptr_ln, _n_rel, _n_ln, sec_chars = sh
        sec_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        sec_bytes = b""
        if raw_size > 0 and ptr_raw > 0 and ptr_raw < len(data):
            sec_bytes = data[ptr_raw : min(len(data), ptr_raw + raw_size)]

        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_address=vaddr,
                virtual_size=vsize,
                file_offset=ptr_raw,
                raw_size=raw_size,
                flags=sec_chars,
                is_readable=bool(sec_chars & _SCN_MEM_READ),
                is_writable=bool(sec_chars & _SCN_MEM_WRITE),
                is_executable=bool(sec_chars & _SCN_MEM_EXECUTE),
                entropy=shannon_entropy(sec_bytes) if sec_bytes else 0.0,
                chi_square=chi_square_uniformity(sec_bytes) if len(sec_bytes) >= 256 else 0.0,
                section_type="PE_SECTION",
            )
        )

    # Data Directories parsing
    exports: list[SymbolInfo] = []
    imports: list[SymbolInfo] = []
    libraries: list[str] = []
    pdb_path = ""
    tls_callback_count = 0
    has_signature = False
    signature_size = 0
    has_reloc_dir = False

    # [0] Export Table
    if len(data_dirs) > 0 and data_dirs[0][0] > 0 and data_dirs[0][1] > 0:
        exports = _parse_exports(data, sections, data_dirs[0][0])

    # [1] Import Table
    if len(data_dirs) > 1 and data_dirs[1][0] > 0 and data_dirs[1][1] > 0:
        libraries, imports = _parse_imports(data, sections, data_dirs[1][0], bits)

    # [4] Security / Authenticode Certificate Table (VirtualAddress is a FILE OFFSET!)
    if len(data_dirs) > 4 and data_dirs[4][0] > 0 and data_dirs[4][1] > 0:
        sec_off, sec_sz = data_dirs[4]
        if sec_off + sec_sz <= len(data):
            has_signature = True
            signature_size = sec_sz

    # [5] Base Relocation Table
    if len(data_dirs) > 5 and data_dirs[5][0] > 0 and data_dirs[5][1] > 0:
        has_reloc_dir = True

    # [6] Debug Directory (CodeView RSDS PDB path)
    if len(data_dirs) > 6 and data_dirs[6][0] > 0 and data_dirs[6][1] > 0:
        pdb_path = _parse_debug_pdb(data, sections, data_dirs[6][0], data_dirs[6][1])

    # [9] TLS Directory
    if len(data_dirs) > 9 and data_dirs[9][0] > 0 and data_dirs[9][1] > 0:
        tls_callback_count = _parse_tls_callbacks(data, sections, data_dirs[9][0], bits, image_base)

    # [13] Delay Import Descriptor
    if len(data_dirs) > 13 and data_dirs[13][0] > 0 and data_dirs[13][1] > 0:
        delay_libs, delay_imps = _parse_delay_imports(data, sections, data_dirs[13][0], bits)
        libraries.extend(delay_libs)
        imports.extend(delay_imps)

    is_dll = bool(characteristics & _IMAGE_FILE_DLL)
    binary_type = "shared_library" if is_dll else "executable"
    relocs_stripped = bool(characteristics & _IMAGE_FILE_RELOCS_STRIPPED)
    has_aslr = bool(dll_characteristics & _DLL_CHAR_DYNAMIC_BASE) and not relocs_stripped
    has_high_entropy_va = bool(dll_characteristics & _DLL_CHAR_HIGH_ENTROPY_VA)
    has_nx = bool(dll_characteristics & _DLL_CHAR_NX_COMPAT)
    has_cfg = bool(dll_characteristics & _DLL_CHAR_GUARD_CF)
    has_force_integrity = bool(dll_characteristics & _DLL_CHAR_FORCE_INTEGRITY)
    has_no_seh = bool(dll_characteristics & _DLL_CHAR_NO_SEH)
    has_appcontainer = bool(dll_characteristics & _DLL_CHAR_APPCONTAINER)

    # Check /GS security cookie via imports or CRT symbols (or LoadConfig)
    import_names = {sym.name for sym in imports}
    has_gs_cookie = any(
        token in name
        for name in import_names
        for token in ("__security_check_cookie", "__security_cookie", "__report_gsfailure")
    )
    if not has_gs_cookie and len(data_dirs) > 10 and data_dirs[10][0] > 0:
        has_gs_cookie = _check_load_config_cookie(data, sections, data_dirs[10][0], bits)

    hardening_flags: dict[str, Any] = {
        "nx": has_nx,
        "aslr": has_aslr,
        "high_entropy_va": has_high_entropy_va,
        "relocs_stripped": relocs_stripped,
        "has_reloc_dir": has_reloc_dir,
        "cfg": has_cfg,
        "force_integrity": has_force_integrity,
        "no_seh": has_no_seh,
        "appcontainer": has_appcontainer,
        "stack_canary": has_gs_cookie,
        "authenticode": has_signature,
        "dll_characteristics": dll_characteristics,
    }

    is_stripped = num_symbols == 0 and ptr_symtab == 0
    has_full_pdb_path = bool(pdb_path) and ("\\" in pdb_path or "/" in pdb_path)

    return BinaryInfo(
        path=path,
        file_size=len(data),
        sha256=sha256_bytes(data),
        format=BinaryFormat.PE,
        arch=arch,
        bits=bits,
        endianness="little",
        binary_type=binary_type,
        entry_point=entry_point,
        overall_entropy=shannon_entropy(data),
        sections=sections,
        segments=[],
        imports=imports,
        exports=exports,
        symbols=imports + exports,
        libraries=dedupe_preserve_order(libraries),
        pdb_path=pdb_path,
        rich_entries=rich_entries,
        rich_checksum_valid=rich_checksum_valid,
        tls_callback_count=tls_callback_count,
        has_signature=has_signature,
        signature_size=signature_size,
        is_stripped=is_stripped,
        has_debug_info=has_full_pdb_path or num_symbols > 0,
        cfi_features=["GUARD_CF"] if has_cfg else [],
        hardening_flags=hardening_flags,
        metadata={
            "machine": machine,
            "timestamp": time_date_stamp,
            "subsystem": _SUBSYSTEM_NAMES.get(subsystem, f"subsystem_{subsystem}"),
            "image_base": image_base,
        },
        parse_warnings=warnings,
    )


def _rva_to_offset(sections: list[SectionInfo], rva: int) -> int | None:
    for sec in sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.virtual_address <= rva < sec.virtual_address + span:
            rel = rva - sec.virtual_address
            if rel < sec.raw_size:
                return sec.file_offset + rel
            return None
    if rva < 0x1000:
        return rva
    return None


def _parse_rich_header(data: bytes, e_lfanew: int) -> tuple[list[RichEntry], bool | None]:
    stub = data[: min(e_lfanew, len(data))]
    rich_pos = stub.find(b"Rich", 0x80)
    if rich_pos == -1 or rich_pos + 8 > len(stub):
        return [], None

    xor_key = struct.unpack_from("<I", stub, rich_pos + 4)[0]
    dans_target = 0x536E6144 ^ xor_key  # "DanS" ^ key

    dans_pos = -1
    for pos in range(rich_pos - 4, 0x3C, -4):
        val = struct.unpack_from("<I", stub, pos)[0]
        if val == dans_target:
            dans_pos = pos
            break

    if dans_pos == -1 or dans_pos + 16 > rich_pos:
        return [], False

    entries: list[RichEntry] = []
    for pos in range(dans_pos + 16, rich_pos, 8):
        if pos + 8 > rich_pos:
            break
        enc_comp, enc_count = struct.unpack_from("<II", stub, pos)
        comp_id = enc_comp ^ xor_key
        count = enc_count ^ xor_key
        prod_id = (comp_id >> 16) & 0xFFFF
        build_id = comp_id & 0xFFFF
        entries.append(
            RichEntry(
                product_id=prod_id,
                build_id=build_id,
                count=count,
                product_name=_RICH_PROD_NAMES.get(prod_id, f"Prod_0x{prod_id:04x}"),
            )
        )

    # Verify Rich Header checksum:
    # sum(rol32(byte_i, i) for i in 0..dans_pos excluding 0x3c..0x40) + sum(rol32(comp_id, count & 31))
    checksum = dans_pos
    for idx in range(dans_pos):
        if 0x3C <= idx < 0x40:
            continue
        b = stub[idx]
        rot = idx & 31
        checksum = (checksum + ((b << rot) | (b >> (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    for entry in entries:
        comp_id = (entry.product_id << 16) | entry.build_id
        rot = entry.count & 31
        checksum = (checksum + (((comp_id << rot) | (comp_id >> (32 - rot))) & 0xFFFFFFFF)) & 0xFFFFFFFF

    return entries, (checksum & 0xFFFFFFFF) == xor_key


def _parse_exports(data: bytes, sections: list[SectionInfo], rva: int) -> list[SymbolInfo]:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return []
    exp_dir = unpack_from_safe("<IIHHIIIIIII", data, off)
    if exp_dir is None:
        return []
    (
        _chars,
        _ts,
        _maj,
        _min,
        _name_rva,
        _base,
        num_funcs,
        num_names,
        addr_funcs_rva,
        addr_names_rva,
        addr_ords_rva,
    ) = exp_dir

    funcs_off = _rva_to_offset(sections, addr_funcs_rva)
    names_off = _rva_to_offset(sections, addr_names_rva)
    ords_off = _rva_to_offset(sections, addr_ords_rva)
    if funcs_off is None or names_off is None or ords_off is None:
        return []

    exports: list[SymbolInfo] = []
    for idx in range(min(num_names, 10000)):
        nrva_rec = unpack_from_safe("<I", data, names_off + idx * 4)
        ord_rec = unpack_from_safe("<H", data, ords_off + idx * 2)
        if nrva_rec is None or ord_rec is None:
            break
        name_off = _rva_to_offset(sections, nrva_rec[0])
        if name_off is None:
            continue
        sym_name = read_cstring(data, name_off, 512)
        ord_idx = ord_rec[0]
        func_rva = 0
        if ord_idx < num_funcs:
            fr = unpack_from_safe("<I", data, funcs_off + ord_idx * 4)
            if fr is not None:
                func_rva = fr[0]
        if sym_name:
            exports.append(SymbolInfo(name=sym_name, kind="export", address=func_rva))
    return exports


def _parse_imports(
    data: bytes, sections: list[SectionInfo], rva: int, bits: int
) -> tuple[list[str], list[SymbolInfo]]:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return [], []
    libraries: list[str] = []
    imports: list[SymbolInfo] = []
    for idx in range(512):
        desc = unpack_from_safe("<IIIII", data, off + idx * 20)
        if desc is None:
            break
        orig_first_thunk, _ts, _fwd, name_rva, first_thunk = desc
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_offset(sections, name_rva)
        dll_name = read_cstring(data, name_off, 256) if name_off is not None else ""
        if dll_name:
            libraries.append(dll_name)
        thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
        thunk_off = _rva_to_offset(sections, thunk_rva)
        if thunk_off is None:
            continue
        imports.extend(_read_thunk_list(data, sections, thunk_off, dll_name, bits))
    return libraries, imports


def _parse_delay_imports(
    data: bytes, sections: list[SectionInfo], rva: int, bits: int
) -> tuple[list[str], list[SymbolInfo]]:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return [], []
    libraries: list[str] = []
    imports: list[SymbolInfo] = []
    for idx in range(256):
        desc = unpack_from_safe("<IIIIIIII", data, off + idx * 32)
        if desc is None:
            break
        attrs, name_rva, _hmod, _iat, int_rva, _biat, _uiat, _ts = desc
        if name_rva == 0 and int_rva == 0:
            break
        # attrs == 1 means RVA-based (standard modern PE)
        if attrs == 1:
            name_off = _rva_to_offset(sections, name_rva)
            dll_name = read_cstring(data, name_off, 256) if name_off is not None else ""
            if dll_name:
                libraries.append(dll_name)
            thunk_off = _rva_to_offset(sections, int_rva)
            if thunk_off is not None:
                imports.extend(_read_thunk_list(data, sections, thunk_off, dll_name, bits))
    return libraries, imports


def _read_thunk_list(
    data: bytes,
    sections: list[SectionInfo],
    thunk_off: int,
    dll_name: str,
    bits: int,
) -> list[SymbolInfo]:
    fmt = "<Q" if bits == 64 else "<I"
    step = 8 if bits == 64 else 4
    ord_flag = (1 << 63) if bits == 64 else (1 << 31)
    syms: list[SymbolInfo] = []
    for idx in range(10000):
        rec = unpack_from_safe(fmt, data, thunk_off + idx * step)
        if rec is None:
            break
        val = rec[0]
        if val == 0:
            break
        if val & ord_flag:
            syms.append(SymbolInfo(name=f"Ordinal#{val & 0xFFFF}", kind="import", library=dll_name))
        else:
            hint_off = _rva_to_offset(sections, val & 0x7FFFFFFF)
            if hint_off is not None:
                fn_name = read_cstring(data, hint_off + 2, 512)
                if fn_name:
                    syms.append(SymbolInfo(name=fn_name, kind="import", library=dll_name))
    return syms


def _parse_debug_pdb(data: bytes, sections: list[SectionInfo], rva: int, size: int) -> str:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return ""
    count = min(size // 28, 32)
    for idx in range(count):
        rec = unpack_from_safe("<IIHHIIII", data, off + idx * 28)
        if rec is None:
            break
        _chars, _ts, _maj, _min, dbg_type, dbg_size, _addr_raw, ptr_raw = rec
        if dbg_type == 2 and dbg_size >= 24 and ptr_raw + dbg_size <= len(data):
            if data[ptr_raw : ptr_raw + 4] == b"RSDS":
                return read_cstring(data, ptr_raw + 24, dbg_size - 24)
    return ""


def _parse_tls_callbacks(
    data: bytes, sections: list[SectionInfo], rva: int, bits: int, image_base: int
) -> int:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return 0
    if bits == 64:
        tls = unpack_from_safe("<QQQQII", data, off)
        if tls is None:
            return 0
        addr_callbacks = tls[3]
        step, fmt = 8, "<Q"
    else:
        tls = unpack_from_safe("<IIIIII", data, off)
        if tls is None:
            return 0
        addr_callbacks = tls[3]
        step, fmt = 4, "<I"

    if addr_callbacks <= image_base:
        return 0
    cb_rva = addr_callbacks - image_base
    cb_off = _rva_to_offset(sections, cb_rva)
    if cb_off is None:
        return 0
    count = 0
    for idx in range(64):
        rec = unpack_from_safe(fmt, data, cb_off + idx * step)
        if rec is None or rec[0] == 0:
            break
        count += 1
    return count


def _check_load_config_cookie(
    data: bytes, sections: list[SectionInfo], rva: int, bits: int
) -> bool:
    off = _rva_to_offset(sections, rva)
    if off is None:
        return False
    if bits == 64:
        # Size (4) ... SecurityCookie is at offset 88 in 64-bit IMAGE_LOAD_CONFIG_DIRECTORY64
        rec = unpack_from_safe("<I", data, off)
        if rec is None or rec[0] < 96:
            return False
        cookie = unpack_from_safe("<Q", data, off + 88)
        return cookie is not None and cookie[0] != 0
    rec = unpack_from_safe("<I", data, off)
    if rec is None or rec[0] < 64:
        return False
    cookie = unpack_from_safe("<I", data, off + 60)
    return cookie is not None and cookie[0] != 0
