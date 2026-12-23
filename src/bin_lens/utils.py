"""Low-level binary reading, entropy, chi-square, and IOC string utilities."""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from typing import Iterable

from .models import StringMatch

_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b"
)
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*")
_UNIX_SENSITIVE_PATH_RE = re.compile(
    r"/(?:tmp|var/tmp|dev/shm|etc/(?:passwd|shadow|ld\.so\.preload)|proc/self|root|home/[A-Za-z0-9_.-]+)[A-Za-z0-9_./-]*"
)
_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:/bin/(?:sh|bash|dash|zsh)|cmd\.exe|powershell(?:\.exe)?|curl\s+|wget\s+|nc\s+-e|chmod\s+\+x|LD_PRELOAD=|VirtualAlloc|CreateRemoteThread|ptrace)",
    re.IGNORECASE,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    length = len(data)
    if length == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def chi_square_uniformity(data: bytes) -> float:
    """Compute Pearson chi-square statistic against uniform 256-byte distribution.

    Very low values (~180-320 on large buffers) combined with entropy > 7.5
    indicate true encrypted or compressed randomness rather than structured data.
    """
    length = len(data)
    if length < 256:
        return 0.0
    expected = length / 256.0
    counts = Counter(data)
    chi2 = 0.0
    for byte_val in range(256):
        diff = counts.get(byte_val, 0) - expected
        chi2 += (diff * diff) / expected
    return round(chi2, 2)


def read_cstring(data: bytes, offset: int, max_len: int = 4096) -> str:
    """Read a NUL-terminated UTF-8/ASCII string safely from bounds."""
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("utf-8", errors="replace")


def unpack_from_safe(fmt: str, data: bytes, offset: int) -> tuple[Any, ...] | None:
    """Unpack struct format if completely within bounds; otherwise return None."""
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        return None
    return struct.unpack_from(fmt, data, offset)


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def classify_string(text: str) -> str:
    if _URL_RE.search(text):
        return "url"
    if _SUSPICIOUS_CMD_RE.search(text):
        return "command"
    if _IPV4_RE.search(text):
        return "ipv4"
    if _WIN_PATH_RE.search(text) or _UNIX_SENSITIVE_PATH_RE.search(text):
        return "path"
    return "generic"


def extract_strings(
    data: bytes,
    min_len: int = 5,
    max_matches: int = 500,
    include_utf16: bool = True,
    ioc_only: bool = False,
) -> list[StringMatch]:
    """Extract ASCII and UTF-16LE printable strings with IOC categorization."""
    results: list[StringMatch] = []
    seen: set[tuple[str, str]] = set()

    ascii_pattern = re.compile(rb"[ -~]{%d,}" % max(3, min_len))
    for match in ascii_pattern.finditer(data):
        val = match.group().decode("ascii", errors="ignore").strip()
        if len(val) < min_len:
            continue
        category = classify_string(val)
        if ioc_only and category == "generic":
            continue
        key = ("ascii", val)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            StringMatch(
                offset=match.start(),
                encoding="ascii",
                value=val[:256],
                category=category,
            )
        )
        if len(results) >= max_matches:
            return results

    if include_utf16:
        utf16_pattern = re.compile(rb"(?:[ -~]\x00){%d,}" % max(4, min_len))
        for match in utf16_pattern.finditer(data):
            val = match.group().decode("utf-16le", errors="ignore").strip()
            if len(val) < min_len:
                continue
            category = classify_string(val)
            if ioc_only and category == "generic":
                continue
            key = ("utf-16le", val)
            if key in seen:
                continue
            seen.add(key)
            results.append(
                StringMatch(
                    offset=match.start(),
                    encoding="utf-16le",
                    value=val[:256],
                    category=category,
                )
            )
            if len(results) >= max_matches:
                return results

    return results


def dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out
