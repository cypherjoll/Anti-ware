"""Typed, JSON-serialisable models used by the local iOS scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
from typing import Any, Mapping


class Severity(str, Enum):
    """Finding severity, ordered only by its human meaning."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IndicatorType(str, Enum):
    """IOC kinds supported by the native and STIX rule loaders."""

    DOMAIN = "domain"
    URL = "url"
    FILE_PATH = "file_path"
    FILE_NAME = "file_name"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    PROCESS = "process"
    APP_ID = "app_id"
    CONFIG_PROFILE_ID = "configuration_profile_id"
    TEXT = "text"


class MatchMode(str, Enum):
    """How an indicator is compared with an artifact value."""

    EXACT = "exact"
    CONTAINS = "contains"
    PREFIX = "prefix"
    GLOB = "glob"
    SUBDOMAIN = "subdomain"


@dataclass(frozen=True, slots=True)
class ScanLimits:
    """Hard resource limits which make hostile inputs fail closed.

    Limits apply to bytes actually read, not merely to declared sizes.  Nested
    archives are intentionally not expanded.
    """

    max_files: int = 50_000
    max_file_bytes: int = 25 * 1024 * 1024
    max_total_bytes: int = 1024 * 1024 * 1024
    max_archive_members: int = 20_000
    max_archive_bytes: int = 512 * 1024 * 1024
    max_archive_metadata_bytes: int = 64 * 1024 * 1024
    max_archive_uncompressed_bytes: int = 512 * 1024 * 1024
    max_manifest_bytes: int = 256 * 1024 * 1024
    max_compression_ratio: float = 200.0
    max_json_depth: int = 64
    max_string_candidates: int = 100_000
    max_structured_nodes: int = 200_000
    max_findings: int = 10_000
    max_warnings: int = 10_000
    max_match_operations: int = 5_000_000
    max_sqlite_vm_steps: int = 2_000_000

    def __post_init__(self) -> None:
        for name in (
            "max_files",
            "max_file_bytes",
            "max_total_bytes",
            "max_archive_members",
            "max_archive_bytes",
            "max_archive_metadata_bytes",
            "max_archive_uncompressed_bytes",
            "max_manifest_bytes",
            "max_json_depth",
            "max_string_candidates",
            "max_structured_nodes",
            "max_findings",
            "max_warnings",
            "max_match_operations",
            "max_sqlite_vm_steps",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be greater than zero")
        if self.max_compression_ratio < 1.0:
            raise ValueError("max_compression_ratio must be at least 1")
        if self.max_file_bytes > self.max_total_bytes:
            raise ValueError("max_file_bytes cannot exceed max_total_bytes")
        if self.max_archive_metadata_bytes > self.max_archive_bytes:
            raise ValueError("max_archive_metadata_bytes cannot exceed max_archive_bytes")


@dataclass(frozen=True, slots=True)
class ScanOptions:
    """Options shared by :class:`Scanner` and the convenience API."""

    rule_paths: tuple[Path, ...] = ()
    include_posture: bool = True
    limits: ScanLimits = field(default_factory=ScanLimits)
    include_paths: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_paths", tuple(Path(p) for p in self.rule_paths))


@dataclass(frozen=True, slots=True)
class Rule:
    """A single normalised IOC rule."""

    id: str
    name: str
    indicator_type: IndicatorType
    value: str
    match: MatchMode = MatchMode.EXACT
    severity: Severity = Severity.HIGH
    confidence: int = 80
    description: str = ""
    source: str = "local-rule"
    family: str = ""
    tags: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.value.strip():
            raise ValueError("rule id and value cannot be empty")
        for label, value, maximum in (
            ("id", self.id, 256),
            ("name", self.name, 512),
            ("value", self.value, 4096),
            ("description", self.description, 4096),
            ("source", self.source, 2048),
            ("family", self.family, 256),
        ):
            if len(value) > maximum:
                raise ValueError(f"rule {label} exceeds {maximum} characters")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, int):
            raise ValueError("rule confidence must be an integer between 0 and 100")
        if not 0 <= self.confidence <= 100:
            raise ValueError("rule confidence must be between 0 and 100")
        if len(self.tags) > 100 or any(len(str(tag)) > 256 for tag in self.tags):
            raise ValueError("rule tags exceed the supported count or length")
        if self.indicator_type in {
            IndicatorType.HASH_MD5,
            IndicatorType.HASH_SHA1,
            IndicatorType.HASH_SHA256,
        } and self.match is not MatchMode.EXACT:
            raise ValueError("hash rules support exact matching only")
        if self.indicator_type is IndicatorType.DOMAIN and self.match not in {
            MatchMode.EXACT,
            MatchMode.SUBDOMAIN,
        }:
            raise ValueError("domain rules support exact or subdomain matching only")
        if self.indicator_type is IndicatorType.URL and self.match not in {
            MatchMode.EXACT,
            MatchMode.CONTAINS,
            MatchMode.PREFIX,
        }:
            raise ValueError("URL rules support exact, contains or prefix matching only")
        object.__setattr__(self, "tags", tuple(str(tag) for tag in self.tags))
        object.__setattr__(self, "metadata", dict(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-safe representation."""

        return _jsonable(self)


@dataclass(slots=True)
class Artifact:
    """In-memory scan unit; raw bytes are deliberately excluded from reports."""

    logical_path: str
    kind: str
    data: bytes = field(repr=False)
    source: str = "filesystem"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    @property
    def size(self) -> int:
        """Number of bytes read for this artifact."""

        return len(self.data)


@dataclass(frozen=True, slots=True)
class Finding:
    """Explainable IOC match without source-content excerpts."""

    rule_id: str
    rule_name: str
    indicator_type: str
    indicator: str
    artifact: str
    artifact_kind: str
    severity: str
    confidence: int
    explanation: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return this finding as JSON-safe primitives."""

        return _jsonable(self)


@dataclass(frozen=True, slots=True)
class PostureFinding:
    """A defensive posture observation, separate from IOC attribution."""

    check_id: str
    title: str
    severity: str
    status: str
    artifact: str
    explanation: str
    recommendation: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return this posture observation as JSON-safe primitives."""

        return _jsonable(self)


@dataclass(frozen=True, slots=True)
class ScanWarning:
    """Non-fatal, sanitised scan warning."""

    code: str
    message: str
    artifact: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return this warning as JSON-safe primitives."""

        return _jsonable(self)


@dataclass(slots=True)
class ScanStats:
    """Counters describing coverage and enforced limits."""

    artifacts_discovered: int = 0
    artifacts_scanned: int = 0
    artifacts_skipped: int = 0
    bytes_scanned: int = 0
    archive_members: int = 0
    ioc_matches: int = 0
    posture_checks: int = 0
    warnings: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return counters as a plain dictionary."""

        return _jsonable(self)


@dataclass(slots=True)
class ScanReport:
    """Complete deterministic scan output (except timestamps and scan id)."""

    scan_id: str
    started_at: str
    completed_at: str
    target: str
    target_type: str
    rules_loaded: int
    analysis_status: str = "incomplete"
    coverage_complete: bool = False
    tool_version: str = "0.1.0"
    ruleset_sha256: str = ""
    rule_pack_ids: list[str] = field(default_factory=list)
    rule_packs: list[dict[str, Any]] = field(default_factory=list)
    limits: ScanLimits = field(default_factory=ScanLimits)
    findings: list[Finding] = field(default_factory=list)
    posture_findings: list[PostureFinding] = field(default_factory=list)
    warnings: list[ScanWarning] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    schema_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        """Return the public report schema using only JSON primitives."""

        return {
            "schema_version": self.schema_version,
            "scan_id": self.scan_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "target": self.target,
            "target_type": self.target_type,
            "rules_loaded": self.rules_loaded,
            "analysis_status": self.analysis_status,
            "coverage_complete": self.coverage_complete,
            "tool_version": self.tool_version,
            "ruleset_sha256": self.ruleset_sha256,
            "rule_pack_ids": list(self.rule_pack_ids),
            "rule_packs": _jsonable(self.rule_packs),
            "limits": _jsonable(self.limits),
            "findings": [item.to_dict() for item in self.findings],
            "posture_findings": [item.to_dict() for item in self.posture_findings],
            "warnings": [item.to_dict() for item in self.warnings],
            "stats": self.stats.to_dict(),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialise the report without writing it or sending telemetry."""

        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=True)


def _jsonable(value: Any) -> Any:
    """Convert scanner dataclasses and containers to JSON primitives."""

    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "__dataclass_fields__"):
        return {
            name: _jsonable(getattr(value, name))
            for name in value.__dataclass_fields__
            if name != "data"
        }
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list, set)):
        return [_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)
