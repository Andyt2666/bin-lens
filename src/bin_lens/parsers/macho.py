"""Pure-Python Mach-O (32/64, LE/BE) and Universal Fat binary forensic parser."""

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
    chi_square_uniformity,
    dedupe_preserve_order,
    read_cstring,
    sha256_bytes,
    shannon_entropy,
    unpack_from_safe,
)

MH_MAGIC_32_BE = 0xFEEDFACE
MH_MAGIC_32_LE = 0xCEFAEDFE
MH_MAGIC_64_BE = 0xFEEDFACF
MH_MAGIC_64_LE = 0xCFFAEDFE

FAT_MAGIC_BE = 0xCAFEBABE
FAT_MAGIC_LE = 0xBEBAFECA
FAT_MAGIC_64_BE = 0xCAFEBABF
FAT_MAGIC_64_LE = 0xBFBAFECA

_CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "AArch64",
    0x0200000C: "AArch64_32",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}

_FILE_TYPES = {
    1: "object",
    2: "executable",
    3: "fvmlib",
    4: "core",
    5: "preload",
    6: "shared_library",
    7: "dylinker",
    8: "bundle",
    9: "dylib_stub",
    10: "dsym",
    11: "kext_bundle",
}

_MH_BINDATLOAD = 0x8
_MH_TWOLEVEL = 0x80
_MH_ALLOW_STACK_EXECUTION = 0x20000
_MH_PIE = 0x200000
_MH_NO_HEAP_EXECUTION = 0x1000000

_LC_SEGMENT = 0x1
_LC_SYMTAB = 0x2
_LC_LOAD_DYLIB = 0xC
_LC_ID_DYLIB = 0xD
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_SEGMENT_64 = 0x19
_LC_UUID = 0x1B
_LC_RPATH = 0x8000001C
_LC_CODE_SIGNATURE = 0x1D
_LC_REEXPORT_DYLIB = 0x8000001F
_LC_ENCRYPTION_INFO = 0x21
_LC_MAIN = 0x80000028
_LC_ENCRYPTION_INFO_64 = 0x2C
_LC_BUILD_VERSION = 0x32
_LC_LOAD_UPWARD_DYLIB = 0x80000023

_VM_PROT_READ = 0x1
_VM_PROT_WRITE = 0x2
_VM_PROT_EXECUTE = 0x4


def is_macho_or_fat(data: bytes) -> bool:
    if len(data) < 8:
        return False
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (MH_MAGIC_32_BE, MH_MAGIC_32_LE, MH_MAGIC_64_BE, MH_MAGIC_64_LE):
        return True
    if magic_be in (FAT_MAGIC_BE, FAT_MAGIC_LE, FAT_MAGIC_64_BE, FAT_MAGIC_64_LE):
        return _looks_like_fat_macho(data, magic_be)
    return False


def _looks_like_fat_macho(data: bytes, magic_be: int) -> bool:
    """Disambiguate Mach-O Fat header (0xCAFEBABE) from Java .class files."""
    if len(data) < 28:
        return False
    is_le = magic_be in (FAT_MAGIC_LE, FAT_MAGIC_64_LE)
    is_64 = magic_be in (FAT_MAGIC_64_BE, FAT_MAGIC_64_LE)
    ep = "<" if is_le else ">"
    nfat = struct.unpack_from(f"{ep}I", data, 4)[0]
    if nfat == 0 or nfat > 32:
        return False
    entry_size = 32 if is_64 else 20
    header_end = 8 + nfat * entry_size
    if header_end > len(data):
        return False
    if is_64:
        rec = unpack_from_safe(f"{ep}IIQQII", data, 8)
        if rec is None:
            return False
        _, _, offset, size, _, _ = rec
    else:
        rec = unpack_from_safe(f"{ep}IIIII", data, 8)
        if rec is None:
            return False
        _, _, offset, size, _ = rec
    return offset >= header_end and offset + size <= len(data)


def parse_macho(data: bytes, path: str = "<memory>") -> BinaryInfo:
    if len(data) < 28:
        raise ValueError("Truncated Mach-O binary")

    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC_BE, FAT_MAGIC_LE, FAT_MAGIC_64_BE, FAT_MAGIC_64_LE):
        return _parse_fat_macho(data, path, magic_be)
    return _parse_single_macho(data, path)


def _parse_fat_macho(data: bytes, path: str, magic_be: int) -> BinaryInfo:
    is_le = magic_be in (FAT_MAGIC_LE, FAT_MAGIC_64_LE)
    is_64 = magic_be in (FAT_MAGIC_64_BE, FAT_MAGIC_64_LE)
    ep = "<" if is_le else ">"
    nfat = struct.unpack_from(f"{ep}I", data, 4)[0]
    entry_size = 32 if is_64 else 20

    slices: list[BinaryInfo] = []
    warnings: list[str] = []
    arches: list[str] = []

    for idx in range(min(nfat, 32)):
        off = 8 + idx * entry_size
        if is_64:
            rec = unpack_from_safe(f"{ep}IIQQII", data, off)
            if rec is None:
                warnings.append(f"Truncated Fat64 arch entry {idx}")
                break
            cputype, _cpusub, slice_off, slice_size, _align, _res = rec
        else:
            rec = unpack_from_safe(f"{ep}IIIII", data, off)
            if rec is None:
                warnings.append(f"Truncated Fat32 arch entry {idx}")
                break
            cputype, _cpusub, slice_off, slice_size, _align = rec

        arch_name = _CPU_TYPES.get(cputype, f"cpu_0x{cputype:x}")
        arches.append(arch_name)
        if slice_off + slice_size > len(data):
            warnings.append(f"Slice {idx} ({arch_name}) exceeds file bounds")
            continue
        slice_bytes = data[slice_off : slice_off + slice_size]
        try:
            slice_info = _parse_single_macho(slice_bytes, f"{path}[{arch_name}]")
            slices.append(slice_info)
        except ValueError as exc:
            warnings.append(f"Slice {idx} ({arch_name}) failed to parse: {exc}")

    primary_bits = slices[0].bits if slices else 64
    primary_type = slices[0].binary_type if slices else "universal"
    all_libs = dedupe_preserve_order(lib for s in slices for lib in s.libraries)
    all_rpaths = dedupe_preserve_order(rp for s in slices for rp in s.rpaths)
    has_sig = bool(slices) and all(s.has_signature for s in slices)

    return BinaryInfo(
        path=path,
        file_size=len(data),
        sha256=sha256_bytes(data),
        format=BinaryFormat.FAT_MACH_O,
        arch="+".join(dedupe_preserve_order(arches)) or "universal",
        bits=primary_bits,
        endianness="little" if is_le else "big",
        binary_type=primary_type,
        overall_entropy=shannon_entropy(data),
        libraries=all_libs,
        rpaths=all_rpaths,
        has_signature=has_sig,
        metadata={"slice_count": len(slices)},
        parse_warnings=warnings,
        slices=slices,
    )


def _parse_single_macho(data: bytes, path: str) -> BinaryInfo:
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == MH_MAGIC_64_LE:
        bits, ep, endianness = 64, "<", "little"
    elif magic_be == MH_MAGIC_64_BE:
        bits, ep, endianness = 64, ">", "big"
    elif magic_be == MH_MAGIC_32_LE:
        bits, ep, endianness = 32, "<", "little"
    elif magic_be == MH_MAGIC_32_BE:
        bits, ep, endianness = 32, ">", "big"
    else:
        raise ValueError(f"Unsupported Mach-O magic: 0x{magic_be:08x}")

    # Note: the magic itself was unpacked BE; in LE Mach-O, fields follow LE.
    if bits == 64:
        hdr = unpack_from_safe(f"{ep}IIIIIIII", data, 0)
        if hdr is None:
            raise ValueError("Truncated Mach-O 64-bit header")
        _magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, flags, _reserved = hdr
        cmd_off = 32
    else:
        hdr = unpack_from_safe(f"{ep}IIIIIII", data, 0)
        if hdr is None:
            raise ValueError("Truncated Mach-O 32-bit header")
        _magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, flags = hdr
        cmd_off = 28

    arch = _CPU_TYPES.get(cputype, f"cpu_0x{cputype:x}")
    binary_type = _FILE_TYPES.get(filetype, f"filetype_{filetype}")

    segments: list[SegmentInfo] = []
    sections: list[SectionInfo] = []
    libraries: list[str] = []
    rpaths: list[str] = []
    symbols: list[SymbolInfo] = []
    imports: list[SymbolInfo] = []
    exports: list[SymbolInfo] = []
    warnings: list[str] = []
    build_id = ""
    entry_point = 0
    has_signature = False
    signature_size = 0
    is_encrypted = False
    min_os = ""

    cmd_end_limit = min(len(data), cmd_off + sizeofcmds)
    pos = cmd_off

    for idx in range(min(ncmds, 4096)):
        if pos + 8 > cmd_end_limit:
            warnings.append(f"Load command {idx} exceeds header sizeofcmds")
            break
        lc_hdr = unpack_from_safe(f"{ep}II", data, pos)
        if lc_hdr is None:
            break
        cmd, cmdsize = lc_hdr
        if cmdsize < 8 or pos + cmdsize > len(data):
            warnings.append(f"Invalid load command size {cmdsize} at cmd {idx}")
            break

        if cmd == _LC_SEGMENT_64:
            seg = unpack_from_safe(f"{ep}16sQQQQIIII", data, pos + 8)
            if seg is not None:
                raw_name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags = seg
                seg_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                segments.append(
                    SegmentInfo(
                        name=seg_name,
                        virtual_address=vmaddr,
                        virtual_size=vmsize,
                        file_offset=fileoff,
                        file_size=filesize,
                        flags=initprot,
                        is_readable=bool(initprot & _VM_PROT_READ),
                        is_writable=bool(initprot & _VM_PROT_WRITE),
                        is_executable=bool(initprot & _VM_PROT_EXECUTE),
                    )
                )
                sec_pos = pos + 72
                for _ in range(min(nsects, 512)):
                    sec = unpack_from_safe(f"{ep}16s16sQQIIIIIIII", data, sec_pos)
                    if sec is None:
                        break
                    s_name_b, s_seg_b, addr, size, foff, _align, _reloff, _nreloc, sflags, _r1, _r2, _r3 = sec
                    s_name = s_name_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    s_seg = s_seg_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    sec_bytes = b""
                    if size > 0 and foff > 0 and foff < len(data):
                        sec_bytes = data[foff : min(len(data), foff + size)]
                    sections.append(
                        SectionInfo(
                            name=f"{s_seg},{s_name}",
                            virtual_address=addr,
                            virtual_size=size,
                            file_offset=foff,
                            raw_size=len(sec_bytes),
                            flags=sflags,
                            is_readable=bool(initprot & _VM_PROT_READ),
                            is_writable=bool(initprot & _VM_PROT_WRITE),
                            is_executable=bool(initprot & _VM_PROT_EXECUTE) or bool(sflags & 0x80000000),
                            entropy=shannon_entropy(sec_bytes) if sec_bytes else 0.0,
                            chi_square=chi_square_uniformity(sec_bytes) if len(sec_bytes) >= 256 else 0.0,
                            section_type=f"0x{sflags:x}",
                        )
                    )
                    sec_pos += 80

        elif cmd == _LC_SEGMENT:
            seg = unpack_from_safe(f"{ep}16sIIIIIIII", data, pos + 8)
            if seg is not None:
                raw_name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags = seg
                seg_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                segments.append(
                    SegmentInfo(
                        name=seg_name,
                        virtual_address=vmaddr,
                        virtual_size=vmsize,
                        file_offset=fileoff,
                        file_size=filesize,
                        flags=initprot,
                        is_readable=bool(initprot & _VM_PROT_READ),
                        is_writable=bool(initprot & _VM_PROT_WRITE),
                        is_executable=bool(initprot & _VM_PROT_EXECUTE),
                    )
                )
                sec_pos = pos + 56
                for _ in range(min(nsects, 512)):
                    sec = unpack_from_safe(f"{ep}16s16sIIIIIIIII", data, sec_pos)
                    if sec is None:
                        break
                    s_name_b, s_seg_b, addr, size, foff, _align, _reloff, _nreloc, sflags, _r1, _r2 = sec
                    s_name = s_name_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    s_seg = s_seg_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    sec_bytes = b""
                    if size > 0 and foff > 0 and foff < len(data):
                        sec_bytes = data[foff : min(len(data), foff + size)]
                    sections.append(
                        SectionInfo(
                            name=f"{s_seg},{s_name}",
                            virtual_address=addr,
                            virtual_size=size,
                            file_offset=foff,
                            raw_size=len(sec_bytes),
                            flags=sflags,
                            is_readable=bool(initprot & _VM_PROT_READ),
                            is_writable=bool(initprot & _VM_PROT_WRITE),
                            is_executable=bool(initprot & _VM_PROT_EXECUTE) or bool(sflags & 0x80000000),
                            entropy=shannon_entropy(sec_bytes) if sec_bytes else 0.0,
                            chi_square=chi_square_uniformity(sec_bytes) if len(sec_bytes) >= 256 else 0.0,
                            section_type=f"0x{sflags:x}",
                        )
                    )
                    sec_pos += 68

        elif cmd in (_LC_LOAD_DYLIB, _LC_LOAD_WEAK_DYLIB, _LC_REEXPORT_DYLIB, _LC_LOAD_UPWARD_DYLIB):
            str_off_rec = unpack_from_safe(f"{ep}I", data, pos + 8)
            if str_off_rec is not None and str_off_rec[0] < cmdsize:
                lib = read_cstring(data, pos + str_off_rec[0], cmdsize - str_off_rec[0])
                if lib:
                    libraries.append(lib)

        elif cmd == _LC_RPATH:
            str_off_rec = unpack_from_safe(f"{ep}I", data, pos + 8)
            if str_off_rec is not None and str_off_rec[0] < cmdsize:
                rp = read_cstring(data, pos + str_off_rec[0], cmdsize - str_off_rec[0])
                if rp:
                    rpaths.append(rp)

        elif cmd == _LC_SYMTAB:
            st = unpack_from_safe(f"{ep}IIII", data, pos + 8)
            if st is not None:
                symoff, nsyms, stroff, strsize = st
                symbols, imports, exports = _parse_symtab(
                    data, symoff, nsyms, stroff, strsize, bits, ep
                )

        elif cmd == _LC_CODE_SIGNATURE:
            cs = unpack_from_safe(f"{ep}II", data, pos + 8)
            if cs is not None and cs[1] > 0:
                has_signature = True
                signature_size = cs[1]

        elif cmd == _LC_UUID and cmdsize >= 24:
            build_id = data[pos + 8 : pos + 24].hex()

        elif cmd == _LC_MAIN:
            mn = unpack_from_safe(f"{ep}QQ", data, pos + 8)
            if mn is not None:
                entry_point = mn[0]

        elif cmd in (_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64):
            ei = unpack_from_safe(f"{ep}III", data, pos + 8)
            if ei is not None and ei[2] != 0:
                is_encrypted = True

        elif cmd == _LC_BUILD_VERSION:
            bv = unpack_from_safe(f"{ep}III", data, pos + 8)
            if bv is not None:
                platform, minos, _sdk = bv
                maj, min_v, patch = (minos >> 16) & 0xFFFF, (minos >> 8) & 0xFF, minos & 0xFF
                min_os = f"platform_{platform}:{maj}.{min_v}.{patch}"

        pos += cmdsize

    all_sym_names = {s.name for s in symbols}
    has_canary = any(s in all_sym_names for s in ("___stack_chk_fail", "___stack_chk_guard", "__stack_chk_fail"))
    has_pie = bool(flags & _MH_PIE)
    allow_stack_exec = bool(flags & _MH_ALLOW_STACK_EXECUTION)
    no_heap_exec = bool(flags & _MH_NO_HEAP_EXECUTION)
    restrict_seg = any(seg.name == "__RESTRICT" for seg in segments)
    is_stripped = not any(s.kind == "internal" for s in symbols) if symbols else True

    hardening_flags: dict[str, Any] = {
        "pie": has_pie,
        "nx": not allow_stack_exec,
        "no_heap_exec": no_heap_exec,
        "stack_canary": has_canary,
        "code_signature": has_signature,
        "bind_at_load": bool(flags & _MH_BINDATLOAD),
        "twolevel_namespace": bool(flags & _MH_TWOLEVEL),
        "restrict_segment": restrict_seg,
        "encrypted": is_encrypted,
        "flags": flags,
    }

    return BinaryInfo(
        path=path,
        file_size=len(data),
        sha256=sha256_bytes(data),
        format=BinaryFormat.MACH_O,
        arch=arch,
        bits=bits,
        endianness=endianness,
        binary_type=binary_type,
        entry_point=entry_point,
        overall_entropy=shannon_entropy(data),
        sections=sections,
        segments=segments,
        imports=imports,
        exports=exports,
        symbols=symbols,
        libraries=dedupe_preserve_order(libraries),
        rpaths=dedupe_preserve_order(rpaths),
        build_id=build_id,
        has_signature=has_signature,
        signature_size=signature_size,
        is_stripped=is_stripped,
        has_debug_info=False,
        hardening_flags=hardening_flags,
        metadata={"filetype": filetype, "cputype": cputype, "min_os": min_os},
        parse_warnings=warnings,
    )


def _parse_symtab(
    data: bytes,
    symoff: int,
    nsyms: int,
    stroff: int,
    strsize: int,
    bits: int,
    ep: str,
) -> tuple[list[SymbolInfo], list[SymbolInfo], list[SymbolInfo]]:
    if stroff + strsize > len(data) or symoff >= len(data):
        return [], [], []
    strtab = data[stroff : stroff + strsize]
    fmt = f"{ep}IBBHQ" if bits == 64 else f"{ep}IBBHI"
    entsize = 16 if bits == 64 else 12

    symbols: list[SymbolInfo] = []
    imports: list[SymbolInfo] = []
    exports: list[SymbolInfo] = []

    for idx in range(min(nsyms, 50000)):
        rec = unpack_from_safe(fmt, data, symoff + idx * entsize)
        if rec is None:
            break
        n_strx, n_type, n_sect, _n_desc, n_value = rec
        # Ignore STAB debug entries (0xE0 mask)
        if n_type & 0xE0:
            continue
        name = read_cstring(strtab, n_strx, 512)
        if not name:
            continue
        n_type_low = n_type & 0x0E
        is_ext = bool(n_type & 0x01)
        if n_type_low == 0x00 and is_ext:
            kind = "import"
        elif is_ext and n_sect != 0:
            kind = "export"
        else:
            kind = "internal"

        sym = SymbolInfo(name=name, kind=kind, address=n_value, binding="EXT" if is_ext else "LOCAL")
        symbols.append(sym)
        if kind == "import":
            imports.append(sym)
        elif kind == "export":
            exports.append(sym)

    return symbols, imports, exports
