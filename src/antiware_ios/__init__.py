"""Antiware iOS: private, local-only evidence triage primitives."""

from .artifacts import ArtifactReadError, ArtifactReader
from .models import (
    Artifact,
    Finding,
    IndicatorType,
    MatchMode,
    PostureFinding,
    Rule,
    ScanLimits,
    ScanOptions,
    ScanReport,
    ScanStats,
    ScanWarning,
    Severity,
)
from .rules import RuleLoadError, RuleSet, load_rules, parse_rule_document
from .scanner import IOSScanner, ScanError, Scanner, scan_path

__all__ = [
    "Artifact",
    "ArtifactReadError",
    "ArtifactReader",
    "Finding",
    "IOSScanner",
    "IndicatorType",
    "MatchMode",
    "PostureFinding",
    "Rule",
    "RuleLoadError",
    "RuleSet",
    "ScanError",
    "ScanLimits",
    "ScanOptions",
    "ScanReport",
    "ScanStats",
    "ScanWarning",
    "Scanner",
    "Severity",
    "load_rules",
    "parse_rule_document",
    "scan_path",
]

__version__ = "0.1.0"
