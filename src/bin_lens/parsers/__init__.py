"""Format detection and unified dispatcher for ELF, PE/COFF, and Mach-O binaries."""

from __future__ import annotations

from pathlib import Path

from ..models import BinaryFormat, BinaryInfo
from .elf import ELF_MAGIC, parse_elf
from .macho import is_macho_or_fat, parse_macho
from .pe import parse_pe


def detect_format(data: bytes) -> BinaryFormat:
    import struct

    if len(data) >= 4 and data[:4] == ELF_MAGIC:
        return BinaryFormat.ELF
    if len(data) >= 64 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 64 <= e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return BinaryFormat.PE
    if is_macho_or_fat(data):
        magic_be = struct.unpack_from(">I", data, 0)[0]
        if magic_be in (0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA):
            return BinaryFormat.FAT_MACH_O
        return BinaryFormat.MACH_O
    return BinaryFormat.UNKNOWN


def parse_binary_bytes(data: bytes, path: str = "<memory>") -> BinaryInfo:
    fmt = detect_format(data)
    if fmt == BinaryFormat.ELF:
        return parse_elf(data, path=path)
    if fmt == BinaryFormat.PE:
        return parse_pe(data, path=path)
    if fmt in (BinaryFormat.MACH_O, BinaryFormat.FAT_MACH_O):
        return parse_macho(data, path=path)
    raise ValueError(f"Unsupported or unrecognized binary format for {path}")


def parse_binary_file(file_path: str | Path) -> BinaryInfo:
    p = Path(file_path)
    data = p.read_bytes()
    return parse_binary_bytes(data, path=str(p))


__all__ = [
    "detect_format",
    "parse_binary_bytes",
    "parse_binary_file",
    "parse_elf",
    "parse_pe",
    "parse_macho",
]
