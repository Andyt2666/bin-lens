"""Core data models for binary metadata, hardening scorecards, findings, and diffs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class BinaryFormat(str, Enum):
    ELF = "ELF"
    PE = "PE"
    MACH_O = "Mach-O"
    FAT_MACH_O = "Fat Mach-O"
    UNKNOWN = "Unknown"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class ControlStatus(str, Enum):
    ENABLED = "enabled"
    PARTIAL = "partial"
    DISABLED = "disabled"
    NOT_APPLICABLE = "n/a"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class SectionInfo:
    name: str
    virtual_address: int
    virtual_size: int
    file_offset: int
    raw_size: int
    flags: int
    is_readable: bool
    is_writable: bool
    is_executable: bool
    entropy: float = 0.0
    chi_square: float = 0.0
    section_type: str = ""

    @property
    def perm_string(self) -> str:
        r = "R" if self.is_readable else "-"
        w = "W" if self.is_writable else "-"
        x = "X" if self.is_executable else "-"
        return f"{r}{w}{x}"


@dataclass(slots=True)
class SegmentInfo:
    name: str
    virtual_address: int
    virtual_size: int
    file_offset: int
    file_size: int
    flags: int
    is_readable: bool
    is_writable: bool
    is_executable: bool

    @property
    def perm_string(self) -> str:
        r = "R" if self.is_readable else "-"
        w = "W" if self.is_writable else "-"
        x = "X" if self.is_executable else "-"
        return f"{r}{w}{x}"


@dataclass(slots=True)
class SymbolInfo:
    name: str
    kind: str  # "import", "export", "internal"
    library: str = ""
    address: int = 0
    binding: str = ""


@dataclass(slots=True)
class RichEntry:
    product_id: int
    build_id: int
    count: int
    product_name: str = ""


@dataclass(slots=True)
class HardeningControl:
    name: str
    status: ControlStatus
    detail: str


@dataclass(slots=True)
class HardeningScorecard:
    score: int
    grade: str
    controls: list[HardeningControl] = field(default_factory=list)

    def get_control(self, name: str) -> HardeningControl | None:
        for ctrl in self.controls:
            if ctrl.name == name:
                return ctrl
        return None


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    message: str
    evidence: str = ""
    remediation: str = ""
    location: str = ""


@dataclass(slots=True)
class StringMatch:
    offset: int
    encoding: str  # "ascii" or "utf-16le"
    value: str
    category: str  # "url", "ipv4", "path", "command", "generic"


@dataclass(slots=True)
class BinaryInfo:
    path: str
    file_size: int
    sha256: str
    format: BinaryFormat
    arch: str
    bits: int
    endianness: str  # "little" or "big"
    binary_type: str  # e.g. "executable", "shared_library", "relocatable", "bundle", "universal"
    entry_point: int = 0
    overall_entropy: float = 0.0
    sections: list[SectionInfo] = field(default_factory=list)
    segments: list[SegmentInfo] = field(default_factory=list)
    imports: list[SymbolInfo] = field(default_factory=list)
    exports: list[SymbolInfo] = field(default_factory=list)
    symbols: list[SymbolInfo] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)
    runpaths: list[str] = field(default_factory=list)
    interpreter: str = ""
    build_id: str = ""
    pdb_path: str = ""
    rich_entries: list[RichEntry] = field(default_factory=list)
    rich_checksum_valid: bool | None = None
    tls_callback_count: int = 0
    has_signature: bool = False
    signature_size: int = 0
    is_stripped: bool | None = None
    has_debug_info: bool = False
    cfi_features: list[str] = field(default_factory=list)
    hardening_flags: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    parse_warnings: list[str] = field(default_factory=list)
    slices: list["BinaryInfo"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _serialize_dataclass(self)


@dataclass(slots=True)
class AuditReport:
    binary: BinaryInfo
    scorecard: HardeningScorecard
    findings: list[Finding] = field(default_factory=list)
    strings: list[StringMatch] = field(default_factory=list)
    slice_reports: list["AuditReport"] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict[str, Any]:
        return _serialize_dataclass(self)


@dataclass(slots=True)
class SectionDelta:
    name: str
    old_raw_size: int | None
    new_raw_size: int | None
    old_entropy: float | None
    new_entropy: float | None
    change_type: str  # "added", "removed", "modified", "unchanged"


@dataclass(slots=True)
class HardeningDelta:
    control: str
    old_status: ControlStatus
    new_status: ControlStatus
    regression: bool


@dataclass(slots=True)
class BinaryDiffReport:
    old_path: str
    new_path: str
    old_format: BinaryFormat
    new_format: BinaryFormat
    size_delta: int
    entropy_delta: float
    hardening_changes: list[HardeningDelta] = field(default_factory=list)
    added_libraries: list[str] = field(default_factory=list)
    removed_libraries: list[str] = field(default_factory=list)
    added_imports: list[str] = field(default_factory=list)
    removed_imports: list[str] = field(default_factory=list)
    added_exports: list[str] = field(default_factory=list)
    removed_exports: list[str] = field(default_factory=list)
    section_deltas: list[SectionDelta] = field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        return any(item.regression for item in self.hardening_changes)

    def to_dict(self) -> dict[str, Any]:
        return _serialize_dataclass(self)


def _serialize_dataclass(obj: Any) -> Any:
    raw = asdict(obj)
    return _normalize_enums(raw)


def _normalize_enums(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {k: _normalize_enums(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_enums(v) for v in value]
    return value
