"""Tests for ELF, PE/COFF, Mach-O, and Universal Fat binary parsers."""

from __future__ import annotations

import struct

import pytest

from bin_lens.models import BinaryFormat
from bin_lens.parsers import detect_format, parse_binary_bytes
from builders import build_elf64, build_fat_macho, build_macho64, build_pe64


def test_parse_hardened_elf64_le():
    data = build_elf64(
        e_machine=62,
        nx=True,
        relro="full",
        pie_flag=True,
        needed=("libc.so.6", "libpthread.so.0"),
        rpath="/opt/app/lib",
        runpath="$ORIGIN/lib",
        cet_flags=0x3,
        build_id=b"\xaa\xbb\xcc\xdd",
    )
    assert detect_format(data) == BinaryFormat.ELF
    info = parse_binary_bytes(data, path="app.elf")

    assert info.format == BinaryFormat.ELF
    assert info.bits == 64
    assert info.endianness == "little"
    assert info.arch == "x86_64"
    assert info.binary_type == "pie_executable"
    assert info.interpreter == "/lib64/ld-linux-x86-64.so.2"
    assert info.libraries == ["libc.so.6", "libpthread.so.0"]
    assert info.rpaths == ["/opt/app/lib"]
    assert info.runpaths == ["$ORIGIN/lib"]
    assert info.build_id == "aabbccdd"
    assert info.cfi_features == ["CET_IBT", "CET_SHSTK"]
    assert info.hardening_flags["nx"] is True
    assert info.hardening_flags["relro"] == "full"
    assert info.hardening_flags["stack_canary"] is True
    assert "__snprintf_chk" in info.hardening_flags["fortify_symbols"]
    assert info.is_stripped is True


def test_parse_elf64_big_endian_aarch64():
    data = build_elf64(
        e_type=2,
        e_machine=183,
        big_endian=True,
        nx=False,
        relro="partial",
        pie_flag=False,
        interpreter="",
        cet_flags=0x3,
        include_symtab=True,
        debug_section=True,
    )
    info = parse_binary_bytes(data, path="fw.elf")
    assert info.endianness == "big"
    assert info.arch == "AArch64"
    assert info.binary_type == "executable"
    assert info.hardening_flags["nx"] is False
    assert info.hardening_flags["relro"] == "partial"
    assert info.cfi_features == ["AARCH64_BTI", "AARCH64_PAC"]
    assert info.is_stripped is False
    assert info.has_debug_info is True


def test_parse_pe64_rich_exports_imports_pdb_tls():
    data = build_pe64(
        is_dll=True,
        nx=True,
        aslr=True,
        high_entropy_va=True,
        cfg=True,
        signed=True,
        include_rich=True,
        imports_by_dll={
            "KERNEL32.dll": ["VirtualAlloc", "CreateRemoteThread"],
            "VCRUNTIME140.dll": ["__security_check_cookie"],
        },
        exports=("InitPlugin", "RunTask"),
        pdb_path=r"C:\Users\alice\src\agent\Release\plugin.pdb",
        tls_callbacks=2,
    )
    assert detect_format(data) == BinaryFormat.PE
    info = parse_binary_bytes(data, path="plugin.dll")

    assert info.format == BinaryFormat.PE
    assert info.bits == 64
    assert info.arch == "x86_64"
    assert info.binary_type == "shared_library"
    assert info.libraries == ["KERNEL32.dll", "VCRUNTIME140.dll"]
    assert {s.name for s in info.imports} == {"VirtualAlloc", "CreateRemoteThread", "__security_check_cookie"}
    assert [s.name for s in info.exports] == ["InitPlugin", "RunTask"]
    assert info.pdb_path == r"C:\Users\alice\src\agent\Release\plugin.pdb"
    assert info.tls_callback_count == 2
    assert info.has_signature is True
    assert info.signature_size == 128
    assert info.rich_checksum_valid is True
    assert len(info.rich_entries) == 2
    assert info.hardening_flags["cfg"] is True
    assert info.hardening_flags["aslr"] is True


def test_parse_pe64_corrupt_rich_checksum():
    data = build_pe64(include_rich=True, corrupt_rich_checksum=True)
    info = parse_binary_bytes(data, path="tampered.exe")
    assert info.rich_checksum_valid is False


def test_parse_macho64_and_fat_universal():
    arm64 = build_macho64(
        cputype=0x0100000C,
        pie=True,
        nx=True,
        signed=True,
        rpaths=("@executable_path/../Frameworks",),
    )
    x64 = build_macho64(
        cputype=0x01000007,
        pie=False,
        nx=False,
        signed=False,
    )

    info_single = parse_binary_bytes(arm64, path="app_arm64")
    assert info_single.format == BinaryFormat.MACH_O
    assert info_single.arch == "AArch64"
    assert info_single.has_signature is True
    assert info_single.rpaths == ["@executable_path/../Frameworks"]
    assert info_single.hardening_flags["pie"] is True
    assert info_single.hardening_flags["stack_canary"] is True

    fat = build_fat_macho([(0x0100000C, arm64), (0x01000007, x64)])
    assert detect_format(fat) == BinaryFormat.FAT_MACH_O
    info_fat = parse_binary_bytes(fat, path="universal_app")
    assert info_fat.format == BinaryFormat.FAT_MACH_O
    assert info_fat.arch == "AArch64+x86_64"
    assert len(info_fat.slices) == 2
    assert info_fat.has_signature is False


def test_java_class_not_misidentified_as_fat_macho():
    # Java class magic 0xCAFEBABE + minor=0, major=55 (0x00000037)
    java_stub = struct.pack(">II", 0xCAFEBABE, 55) + b"\x00" * 64
    assert detect_format(java_stub) == BinaryFormat.UNKNOWN
    with pytest.raises(ValueError):
        parse_binary_bytes(java_stub, path="Main.class")
