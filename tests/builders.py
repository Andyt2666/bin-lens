"""Pure-Python synthetic ELF, PE/COFF, and Mach-O binary builders for deterministic testing."""

from __future__ import annotations

import os
import struct
from typing import Sequence


def build_elf64(
    *,
    e_type: int = 3,  # ET_DYN
    e_machine: int = 62,  # x86_64
    big_endian: bool = False,
    nx: bool = True,
    relro: str = "full",  # "full", "partial", "none"
    pie_flag: bool = True,
    interpreter: str = "/lib64/ld-linux-x86-64.so.2",
    needed: Sequence[str] = ("libc.so.6",),
    rpath: str = "",
    runpath: str = "",
    imports: Sequence[str] = ("printf", "__stack_chk_fail", "__snprintf_chk"),
    exports: Sequence[str] = ("main_entry",),
    include_symtab: bool = False,
    rwx_section: bool = False,
    high_entropy_section: bool = False,
    cet_flags: int = 0x3,  # IBT | SHSTK
    build_id: bytes = b"\xde\xad\xbe\xef\x12\x34\x56\x78",
    debug_section: bool = False,
) -> bytes:
    ep = ">" if big_endian else "<"
    ei_data = 2 if big_endian else 1

    # String tables
    shstrtab = bytearray(b"\x00")
    dynstr = bytearray(b"\x00")

    def add_shstr(s: str) -> int:
        idx = len(shstrtab)
        shstrtab.extend(s.encode("ascii") + b"\x00")
        return idx

    def add_dynstr(s: str) -> int:
        idx = len(dynstr)
        dynstr.extend(s.encode("ascii") + b"\x00")
        return idx

    # Build .interp
    interp_bytes = interpreter.encode("ascii") + b"\x00" if interpreter else b""

    # Build .dynsym
    dynsym = bytearray(24)  # STN_UNDEF
    for name in imports:
        n_idx = add_dynstr(name)
        st_info = (1 << 4) | 2  # STB_GLOBAL, STT_FUNC
        dynsym.extend(struct.pack(f"{ep}IBBHQQ", n_idx, st_info, 0, 0, 0, 0))
    for name in exports:
        n_idx = add_dynstr(name)
        st_info = (1 << 4) | 2
        dynsym.extend(struct.pack(f"{ep}IBBHQQ", n_idx, st_info, 0, 1, 0x1000, 16))

    # Build .dynamic
    dyn_pairs: list[tuple[int, int]] = []
    for lib in needed:
        dyn_pairs.append((1, add_dynstr(lib)))  # DT_NEEDED
    if rpath:
        dyn_pairs.append((15, add_dynstr(rpath)))  # DT_RPATH
    if runpath:
        dyn_pairs.append((29, add_dynstr(runpath)))  # DT_RUNPATH
    if relro == "full":
        dyn_pairs.append((24, 0))  # DT_BIND_NOW
        dyn_pairs.append((30, 0x8))  # DT_FLAGS DF_BIND_NOW
    if pie_flag:
        dyn_pairs.append((0x6FFFFFFB, 0x08000000 | (0x1 if relro == "full" else 0)))  # DT_FLAGS_1
    dyn_pairs.append((0, 0))  # DT_NULL
    dynamic_bytes = b"".join(struct.pack(f"{ep}qQ", tag, val) for tag, val in dyn_pairs)

    # Build .note.gnu.build-id & .note.gnu.property
    notes = bytearray()
    if build_id:
        pad_id = build_id + b"\x00" * ((4 - len(build_id) % 4) % 4)
        notes.extend(struct.pack(f"{ep}III", 4, len(build_id), 3))
        notes.extend(b"GNU\x00")
        notes.extend(pad_id)
    if cet_flags:
        prop_type = 0xC0000000 if e_machine == 183 else 0xC0000002
        prop = struct.pack(f"{ep}III", prop_type, 4, cet_flags) + b"\x00\x00\x00\x00"
        notes.extend(struct.pack(f"{ep}III", 4, len(prop), 5))
        notes.extend(b"GNU\x00")
        notes.extend(prop)

    text_bytes = b"\x90" * 64
    extra_sec_bytes = os.urandom(1024) if high_entropy_section else b"normal_data" * 16

    # Program headers count
    ph_entries: list[tuple[int, int, int, int, int, int, int, int]] = []
    # We'll place program headers right after 64-byte Ehdr
    num_ph = 2  # PT_LOAD + PT_DYNAMIC
    if interp_bytes:
        num_ph += 1
    if relro in ("full", "partial"):
        num_ph += 1
    num_ph += 1  # PT_GNU_STACK
    if notes:
        num_ph += 1

    ehdr_size = 64
    phoff = ehdr_size
    phentsize = 56
    data_start = phoff + num_ph * phentsize

    blob = bytearray(b"\x00" * data_start)

    def append_blob(chunk: bytes, align: int = 8) -> tuple[int, int]:
        while len(blob) % align != 0:
            blob.append(0)
        off = len(blob)
        blob.extend(chunk)
        return off, len(chunk)

    text_off, text_sz = append_blob(text_bytes, 16)
    interp_off, interp_sz = append_blob(interp_bytes, 1) if interp_bytes else (0, 0)
    note_off, note_sz = append_blob(bytes(notes), 8) if notes else (0, 0)
    dynstr_off, dynstr_sz = append_blob(bytes(dynstr), 1)
    dynsym_off, dynsym_sz = append_blob(bytes(dynsym), 8)
    dyn_off, dyn_sz = append_blob(dynamic_bytes, 8)
    extra_off, extra_sz = append_blob(extra_sec_bytes, 8)
    symtab_off, symtab_sz = append_blob(bytes(dynsym), 8) if include_symtab else (0, 0)
    dbg_off, dbg_sz = append_blob(b"DWARF_MOCK", 4) if debug_section else (0, 0)

    # Section table entries
    # idx 0: NULL
    sec_defs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    ]
    # idx 1: .text (ALLOC | EXECINSTR | optional WRITE if rwx_section)
    text_flags = 0x2 | 0x4 | (0x1 if rwx_section else 0)
    sec_defs.append((add_shstr(".text"), 1, text_flags, 0x1000, text_off, text_sz, 0, 0, 16, 0))
    # idx 2: .dynstr
    dynstr_sec_idx = len(sec_defs)
    sec_defs.append((add_shstr(".dynstr"), 3, 0x2, 0x2000, dynstr_off, dynstr_sz, 0, 0, 1, 0))
    # idx 3: .dynsym
    sec_defs.append((add_shstr(".dynsym"), 11, 0x2, 0x3000, dynsym_off, dynsym_sz, dynstr_sec_idx, 1, 8, 24))
    # idx 4: .dynamic
    sec_defs.append((add_shstr(".dynamic"), 6, 0x3, 0x4000, dyn_off, dyn_sz, dynstr_sec_idx, 0, 8, 16))
    if notes:
        sec_defs.append((add_shstr(".note.gnu.property"), 7, 0x2, 0x5000, note_off, note_sz, 0, 0, 8, 0))
    if high_entropy_section:
        sec_defs.append((add_shstr(".packed"), 1, 0x2, 0x6000, extra_off, extra_sz, 0, 0, 8, 0))
    if include_symtab:
        sec_defs.append((add_shstr(".symtab"), 2, 0x0, 0, symtab_off, symtab_sz, dynstr_sec_idx, 1, 8, 24))
    if debug_section:
        sec_defs.append((add_shstr(".debug_info"), 1, 0x0, 0, dbg_off, dbg_sz, 0, 0, 1, 0))

    shstr_idx = len(sec_defs)
    shstr_name = add_shstr(".shstrtab")
    shstr_off, shstr_sz = append_blob(bytes(shstrtab), 1)
    sec_defs.append((shstr_name, 3, 0x0, 0, shstr_off, shstr_sz, 0, 0, 1, 0))

    shoff, _ = append_blob(b"", 8)
    for sd in sec_defs:
        blob.extend(struct.pack(f"{ep}IIQQQQIIQQ", *sd))

    # Populate program headers
    ph_entries.append((1, 0x5, 0, 0, 0, len(blob), len(blob), 0x1000))  # PT_LOAD R+X
    ph_entries.append((2, 0x6, dyn_off, 0x4000, 0x4000, dyn_sz, dyn_sz, 8))  # PT_DYNAMIC
    if interp_bytes:
        ph_entries.append((3, 0x4, interp_off, 0x1200, 0x1200, interp_sz, interp_sz, 1))
    if relro in ("full", "partial"):
        ph_entries.append((0x6474E552, 0x4, dyn_off, 0x4000, 0x4000, dyn_sz, dyn_sz, 8))
    stack_flags = 0x6 | (0x1 if not nx else 0)
    ph_entries.append((0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16))
    if notes:
        ph_entries.append((4, 0x4, note_off, 0x5000, 0x5000, note_sz, note_sz, 8))

    for i, ph in enumerate(ph_entries):
        struct.pack_into(f"{ep}IIQQQQQQ", blob, phoff + i * phentsize, *ph)

    e_ident = struct.pack(
        "4sBBBBB7x",
        b"\x7fELF",
        2,  # ELF64
        ei_data,
        1,  # EV_CURRENT
        0,
        0,
    )
    struct.pack_into(
        f"{ep}16sHHIQQQIHHHHHH",
        blob,
        0,
        e_ident,
        e_type,
        e_machine,
        1,
        0x1000,
        phoff,
        shoff,
        0,
        64,
        phentsize,
        len(ph_entries),
        64,
        len(sec_defs),
        shstr_idx,
    )
    return bytes(blob)


def build_pe64(
    *,
    is_dll: bool = False,
    nx: bool = True,
    aslr: bool = True,
    high_entropy_va: bool = True,
    cfg: bool = True,
    relocs_stripped: bool = False,
    signed: bool = True,
    include_rich: bool = True,
    corrupt_rich_checksum: bool = False,
    imports_by_dll: dict[str, list[str]] | None = None,
    exports: Sequence[str] = (),
    pdb_path: str = "",
    tls_callbacks: int = 0,
    rwx_section: bool = False,
    packed_upx: bool = False,
) -> bytes:
    if imports_by_dll is None:
        imports_by_dll = {
            "KERNEL32.dll": ["GetCurrentProcess", "ExitProcess"],
            "VCRUNTIME140.dll": ["__security_check_cookie"],
        }

    # Build DOS Header + Rich Header up to e_lfanew
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"

    if include_rich:
        dans_pos = 0x80
        entries = [(0x0104, 19330, 12), (0x0103, 19330, 4)]
        # Compute genuine Rich checksum
        xor_key = dans_pos
        for idx in range(dans_pos):
            if 0x3C <= idx < 0x40:
                continue
            b = dos[idx]
            rot = idx & 31
            xor_key = (xor_key + ((b << rot) | (b >> (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for prod, build, cnt in entries:
            comp = (prod << 16) | build
            rot = cnt & 31
            xor_key = (xor_key + (((comp << rot) | (comp >> (32 - rot))) & 0xFFFFFFFF)) & 0xFFFFFFFF

        stored_key = xor_key ^ 0x12345678 if corrupt_rich_checksum else xor_key
        rich_buf = bytearray()
        rich_buf.extend(struct.pack("<IIII", 0x536E6144 ^ stored_key, stored_key, stored_key, stored_key))
        for prod, build, cnt in entries:
            comp = (prod << 16) | build
            rich_buf.extend(struct.pack("<II", comp ^ stored_key, cnt ^ stored_key))
        rich_buf.extend(b"Rich" + struct.pack("<I", stored_key))
        dos.extend(rich_buf)

    while len(dos) % 16 != 0:
        dos.append(0)
    e_lfanew = len(dos)
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    # Layout:
    # Section 0 (.text) -> RVA 0x1000, raw offset 0x400
    # Section 1 (.rdata) -> RVA 0x2000, raw offset 0x600 (holds imports, exports, debug, tls)
    # Section 2 (.reloc or UPX0) -> RVA 0x3000, raw offset 0x1400
    # Optional Security cert appended at end of file (file offset)
    header_alloc = 0x400
    text_rva = 0x1000
    text_off = 0x400
    text_size = 0x200

    rdata_rva = 0x2000
    rdata_off = 0x600
    rdata = bytearray(0xE00)

    # Pack Imports inside .rdata at relative offset 0x000
    imp_rva = rdata_rva
    n_dlls = len(imports_by_dll)
    desc_table_size = (n_dlls + 1) * 20
    cursor = desc_table_size

    for idx, (dll_name, funcs) in enumerate(imports_by_dll.items()):
        dll_str_rel = cursor
        dll_b = dll_name.encode("ascii") + b"\x00"
        rdata[cursor : cursor + len(dll_b)] = dll_b
        cursor += len(dll_b)
        if cursor % 8:
            cursor += 8 - (cursor % 8)

        thunk_rel = cursor
        thunk_len = (len(funcs) + 1) * 8
        cursor += thunk_len

        for f_idx, fn in enumerate(funcs):
            hint_rel = cursor
            fn_b = b"\x00\x00" + fn.encode("ascii") + b"\x00"
            rdata[cursor : cursor + len(fn_b)] = fn_b
            cursor += len(fn_b)
            if cursor % 2:
                cursor += 1
            struct.pack_into("<Q", rdata, thunk_rel + f_idx * 8, rdata_rva + hint_rel)

        struct.pack_into(
            "<IIIII",
            rdata,
            idx * 20,
            rdata_rva + thunk_rel,
            0,
            0,
            rdata_rva + dll_str_rel,
            rdata_rva + thunk_rel,
        )

    imp_size = max(desc_table_size, cursor)

    # Exports at relative offset 0x500
    exp_rva, exp_size = 0, 0
    if exports:
        exp_rel = 0x500
        exp_rva = rdata_rva + exp_rel
        n_exp = len(exports)
        funcs_rel = exp_rel + 40
        names_rel = funcs_rel + n_exp * 4
        ords_rel = names_rel + n_exp * 4
        str_cur = ords_rel + n_exp * 2
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            exp_rel,
            0,
            0,
            0,
            0,
            rdata_rva + str_cur,
            1,
            n_exp,
            n_exp,
            rdata_rva + funcs_rel,
            rdata_rva + names_rel,
            rdata_rva + ords_rel,
        )
        mod_b = b"test.dll\x00"
        rdata[str_cur : str_cur + len(mod_b)] = mod_b
        str_cur += len(mod_b)
        for i, ename in enumerate(exports):
            struct.pack_into("<I", rdata, funcs_rel + i * 4, text_rva + i * 16)
            struct.pack_into("<I", rdata, names_rel + i * 4, rdata_rva + str_cur)
            struct.pack_into("<H", rdata, ords_rel + i * 2, i)
            eb = ename.encode("ascii") + b"\x00"
            rdata[str_cur : str_cur + len(eb)] = eb
            str_cur += len(eb)
        exp_size = str_cur - exp_rel

    # Debug RSDS PDB at relative offset 0x800
    dbg_rva, dbg_size = 0, 0
    if pdb_path:
        dbg_rel = 0x800
        rsds_rel = dbg_rel + 28
        rsds_payload = b"RSDS" + b"\x11" * 16 + struct.pack("<I", 1) + pdb_path.encode("utf-8") + b"\x00"
        rdata[rsds_rel : rsds_rel + len(rsds_payload)] = rsds_payload
        struct.pack_into(
            "<IIHHIIII",
            rdata,
            dbg_rel,
            0,
            0,
            0,
            0,
            2,  # CODEVIEW
            len(rsds_payload),
            rdata_rva + rsds_rel,
            rdata_off + rsds_rel,
        )
        dbg_rva = rdata_rva + dbg_rel
        dbg_size = 28

    # TLS Callbacks at relative offset 0xA00
    tls_rva, tls_size = 0, 0
    image_base = 0x140000000
    if tls_callbacks > 0:
        tls_rel = 0xA00
        cb_rel = 0xA40
        struct.pack_into(
            "<QQQQII",
            rdata,
            tls_rel,
            0,
            0,
            0,
            image_base + rdata_rva + cb_rel,
            0,
            0,
        )
        for i in range(tls_callbacks):
            struct.pack_into("<Q", rdata, cb_rel + i * 8, image_base + text_rva + i * 16)
        tls_rva = rdata_rva + tls_rel
        tls_size = 40

    sec3_rva = 0x3000
    sec3_off = 0x1400
    sec3_bytes = os.urandom(1024) if packed_upx else b"\x00\x30\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00" + b"\x00" * 500
    sec3_name = b"UPX0\x00\x00\x00\x00" if packed_upx else b".reloc\x00\x00"
    reloc_rva, reloc_size = (0, 0) if relocs_stripped else (sec3_rva, 12)

    sec_offset_end = sec3_off + len(sec3_bytes)
    cert_off, cert_size = (sec_offset_end, 128) if signed else (0, 0)

    # Assemble PE headers
    pe_hdr = bytearray()
    pe_hdr.extend(b"PE\x00\x00")
    chars = 0x0020 | (0x2000 if is_dll else 0x0002) | (0x0001 if relocs_stripped else 0)
    pe_hdr.extend(struct.pack("<HHIIIHH", 0x8664, 3, 0x65000000, 0, 0, 240, chars))

    dll_chars = 0
    if high_entropy_va:
        dll_chars |= 0x0020
    if aslr:
        dll_chars |= 0x0040
    if nx:
        dll_chars |= 0x0100
    if cfg:
        dll_chars |= 0x4000

    pe_hdr.extend(
        struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B,  # PE32+
            14,
            0,
            text_size,
            len(rdata),
            0,
            text_rva,
            text_rva,
            image_base,
            0x1000,
            0x200,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            0x4000,
            header_alloc,
            0,
            3,  # windows_cui
            dll_chars,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
    )

    dirs = [(0, 0)] * 16
    dirs[0] = (exp_rva, exp_size)
    dirs[1] = (imp_rva, imp_size)
    dirs[4] = (cert_off, cert_size)
    dirs[5] = (reloc_rva, reloc_size)
    dirs[6] = (dbg_rva, dbg_size)
    dirs[9] = (tls_rva, tls_size)
    for rva_v, sz_v in dirs:
        pe_hdr.extend(struct.pack("<II", rva_v, sz_v))

    text_chars = 0x60000020 | (0x80000000 if rwx_section else 0)
    pe_hdr.extend(struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_size, text_rva, text_size, text_off, 0, 0, 0, 0, text_chars))
    pe_hdr.extend(struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", len(rdata), rdata_rva, len(rdata), rdata_off, 0, 0, 0, 0, 0x40000040))
    pe_hdr.extend(struct.pack("<8sIIIIIIHHI", sec3_name, len(sec3_bytes), sec3_rva, len(sec3_bytes), sec3_off, 0, 0, 0, 0, 0x42000040))

    out = bytearray(dos)
    out.extend(pe_hdr)
    if len(out) < header_alloc:
        out.extend(b"\x00" * (header_alloc - len(out)))
    out.extend(b"\xC3" * text_size)
    out.extend(rdata)
    out.extend(sec3_bytes)
    if signed:
        out.extend(b"\x30\x82\x00\x7c" + b"\xAA" * (cert_size - 4))
    return bytes(out)


def build_macho64(
    *,
    cputype: int = 0x0100000C,  # AArch64
    filetype: int = 2,  # MH_EXECUTE
    pie: bool = True,
    nx: bool = True,
    no_heap_exec: bool = True,
    signed: bool = True,
    dylibs: Sequence[str] = ("/usr/lib/libSystem.B.dylib",),
    rpaths: Sequence[str] = (),
    imports: Sequence[str] = ("_printf", "___stack_chk_fail"),
    exports: Sequence[str] = ("_main",),
    rwx_segment: bool = False,
) -> bytes:
    flags = 0x80  # MH_TWOLEVEL
    if pie:
        flags |= 0x200000
    if not nx:
        flags |= 0x20000
    if no_heap_exec:
        flags |= 0x1000000

    # Prepare symbol & string tables
    strtab = bytearray(b"\x00")
    nlist_buf = bytearray()
    for sym in imports:
        s_off = len(strtab)
        strtab.extend(sym.encode("ascii") + b"\x00")
        nlist_buf.extend(struct.pack("<IBBHQ", s_off, 0x01, 0, 0, 0))
    for sym in exports:
        s_off = len(strtab)
        strtab.extend(sym.encode("ascii") + b"\x00")
        nlist_buf.extend(struct.pack("<IBBHQ", s_off, 0x0F, 1, 0, 0x100001000))

    cmds = bytearray()
    ncmds = 0

    # LC_SEGMENT_64 (__TEXT with __text section)
    initprot = 0x5 | (0x2 if rwx_segment else 0)
    sec_off = 0x400
    sec_size = 0x100
    seg_cmd_size = 72 + 80
    cmds.extend(
        struct.pack(
            "<II16sQQQQIIII",
            0x19,
            seg_cmd_size,
            b"__TEXT",
            0x100000000,
            0x1000,
            0,
            0x500,
            0x7,
            initprot,
            1,
            0,
        )
    )
    cmds.extend(
        struct.pack(
            "<16s16sQQIIIIIIII",
            b"__text",
            b"__TEXT",
            0x100000400,
            sec_size,
            sec_off,
            4,
            0,
            0,
            0x80000400,
            0,
            0,
            0,
        )
    )
    ncmds += 1

    # LC_LOAD_DYLIB
    for dl in dylibs:
        dl_b = dl.encode("ascii") + b"\x00"
        pad = (8 - (24 + len(dl_b)) % 8) % 8
        cmd_sz = 24 + len(dl_b) + pad
        cmds.extend(struct.pack("<IIIIII", 0xC, cmd_sz, 24, 0, 0x10000, 0x10000))
        cmds.extend(dl_b + b"\x00" * pad)
        ncmds += 1

    # LC_RPATH
    for rp in rpaths:
        rp_b = rp.encode("ascii") + b"\x00"
        pad = (8 - (12 + len(rp_b)) % 8) % 8
        cmd_sz = 12 + len(rp_b) + pad
        cmds.extend(struct.pack("<III", 0x8000001C, cmd_sz, 12))
        cmds.extend(rp_b + b"\x00" * pad)
        ncmds += 1

    # LC_UUID
    cmds.extend(struct.pack("<II16s", 0x1B, 24, b"\x01\x02\x03\x04" * 4))
    ncmds += 1

    # LC_MAIN
    cmds.extend(struct.pack("<IIQQ", 0x80000028, 24, 0x400, 0))
    ncmds += 1

    symoff = 0x500
    stroff = symoff + len(nlist_buf)
    sigoff = stroff + len(strtab)
    sig_size = 64 if signed else 0

    # LC_SYMTAB
    cmds.extend(struct.pack("<IIIIII", 0x2, 24, symoff, len(imports) + len(exports), stroff, len(strtab)))
    ncmds += 1

    if signed:
        cmds.extend(struct.pack("<IIII", 0x1D, 16, sigoff, sig_size))
        ncmds += 1

    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, filetype, ncmds, len(cmds), flags, 0)
    out = bytearray(hdr + cmds)
    if len(out) < sec_off:
        out.extend(b"\x00" * (sec_off - len(out)))
    out.extend(b"\xD5\x03\x20\x1F" * (sec_size // 4))  # ARM64 NOPs
    if len(out) < symoff:
        out.extend(b"\x00" * (symoff - len(out)))
    out.extend(nlist_buf)
    out.extend(strtab)
    if signed:
        out.extend(b"\xFA\xDE\x0C\xC0" + b"\x00" * (sig_size - 4))
    return bytes(out)


def build_fat_macho(slices: Sequence[tuple[int, bytes]]) -> bytes:
    header_sz = 8 + len(slices) * 20
    offset = (header_sz + 0xFFF) & ~0xFFF
    entries = []
    blobs = bytearray()
    for cputype, slice_bytes in slices:
        pad = offset - (header_sz + len(blobs))
        if pad > 0:
            blobs.extend(b"\x00" * pad)
        entries.append((cputype, 0, offset, len(slice_bytes), 12))
        blobs.extend(slice_bytes)
        offset += len(slice_bytes)

    fat_hdr = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    for ent in entries:
        fat_hdr.extend(struct.pack(">IIIII", *ent))
    return bytes(fat_hdr + blobs)
