"""Privacy and serialization tests for console, HTML, and JSON reports."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from antiware_ios.models import Finding, ScanReport, ScanStats, ScanWarning
from antiware_ios.reporting import (
    render_console_report,
    render_html_report,
    write_json_report,
)


def report_mapping() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "scan_id": "scan-synthetic-001",
        "started_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:00:01Z",
        "target": r"C:\Users\Synthetic Person\Cases\sample-backup",
        "target_type": "directory",
        "rules_loaded": 1,
        "findings": [
            {
                "rule_id": "rule-<tag>",
                "rule_name": "<script>alert('synthetic')</script>",
                "indicator_type": "domain",
                "indicator": "escape.test/<tag>",
                "artifact": r"private\parent\events.log",
                "artifact_kind": "log",
                "severity": "high",
                "confidence": 90,
                "explanation": "Observed <b>synthetic</b> evidence.",
                "metadata": {"source": "<source>"},
            }
        ],
        "posture_findings": [],
        "warnings": [{"code": "synthetic", "message": "value <unsafe>"}],
        "stats": {
            "artifacts_discovered": 1,
            "artifacts_scanned": 1,
            "artifacts_skipped": 0,
            "bytes_scanned": 42,
            "archive_members": 0,
            "ioc_matches": 1,
            "posture_checks": 0,
            "warnings": 1,
        },
    }


def all_mapping_keys(value: object) -> set[str]:
    """Collect exact JSON object keys without substring false positives."""

    if isinstance(value, dict):
        return set(value).union(
            *(all_mapping_keys(item) for item in value.values())
        )
    if isinstance(value, list):
        return set().union(*(all_mapping_keys(item) for item in value))
    return set()


class ReportingTests(unittest.TestCase):
    def test_console_and_html_redact_parent_paths(self) -> None:
        report = report_mapping()

        console = render_console_report(report)
        html = render_html_report(report)

        for rendered in (console, html):
            self.assertNotIn(r"C:\Users\Synthetic Person\Cases", rendered)
            self.assertNotIn(r"private\parent", rendered)
            self.assertIn("sample-backup", rendered)
            self.assertIn("events.log", rendered)
            self.assertIn("ref ", rendered)

    def test_html_escapes_untrusted_fields_and_has_no_active_script(self) -> None:
        html = render_html_report(
            report_mapping(),
            title="Synthetic </title><script>alert(2)</script>",
        )

        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<b>synthetic</b>", html)
        self.assertIn("&lt;script&gt;alert", html)
        self.assertIn("&lt;b&gt;synthetic&lt;/b&gt;", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("script-src 'none'", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)

    def test_console_strips_control_and_bidirectional_format_characters(self) -> None:
        report = report_mapping()
        report["findings"] = [
            {
                "rule_id": "terminal-rule",
                "rule_name": "Visible\x1b[31m red\x07 \u202ereversed \u2066isolated",
                "indicator": "terminal.test",
                "severity": "high",
                "confidence": 90,
                "artifact": "events.log",
                "explanation": "Synthetic terminal-safety check.",
            }
        ]
        report["warnings"] = [
            {"code": "warning", "message": "bell\x08 bidi\u202d text"}
        ]

        rendered = render_console_report(report)

        for unsafe in ("\x1b", "\x07", "\x08", "\u202d", "\u202e", "\u2066"):
            self.assertNotIn(unsafe, rendered)
        self.assertIn("Visible[31m red reversed isolated", rendered)
        self.assertIn("bell bidi text", rendered)

    def test_json_report_uses_versioned_schema_and_json_primitives(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        destination = Path(temporary.name) / "report.json"
        finding = Finding(
            rule_id="synthetic-rule",
            rule_name="Synthetic rule",
            indicator_type="domain",
            indicator="report.test",
            artifact="events.log",
            artifact_kind="log",
            severity="high",
            confidence=90,
            explanation="Synthetic explanation.",
            metadata={"evidence_kind": "domain_value"},
        )
        report = ScanReport(
            scan_id="scan-synthetic-002",
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:01Z",
            target="input-ref",
            target_type="file",
            rules_loaded=1,
            findings=[finding],
            warnings=[ScanWarning("synthetic-warning", "Synthetic warning")],
            stats=ScanStats(
                artifacts_discovered=1,
                artifacts_scanned=1,
                bytes_scanned=8,
                ioc_matches=1,
                warnings=1,
            ),
        )

        written = write_json_report(report, destination)
        decoded = json.loads(destination.read_text(encoding="utf-8"))

        self.assertEqual(written, destination.resolve())
        self.assertEqual(decoded, report.to_dict())
        self.assertEqual(decoded["schema_version"], "1.0")
        self.assertEqual(decoded["stats"]["ioc_matches"], 1)
        self.assertEqual(decoded["findings"][0]["indicator"], "report.test")
        self.assertNotIn("data", all_mapping_keys(decoded))
        self.assertTrue(destination.read_bytes().endswith(b"\n"))

    def test_json_writer_does_not_clobber_without_explicit_overwrite(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        destination = Path(temporary.name) / "existing.json"
        original = b'{"preserve": true}\n'
        destination.write_bytes(original)

        with self.assertRaises(FileExistsError):
            write_json_report(report_mapping(), destination)

        self.assertEqual(destination.read_bytes(), original)
        self.assertEqual(
            list(destination.parent.glob(f".{destination.name}.*.tmp")),
            [],
        )

        write_json_report(report_mapping(), destination, overwrite=True)
        self.assertEqual(
            json.loads(destination.read_text(encoding="utf-8"))["scan_id"],
            "scan-synthetic-001",
        )

    def test_incomplete_report_uses_attention_state_not_green_check(self) -> None:
        report = {
            "schema_version": "1.0",
            "analysis_status": "incomplete",
            "coverage_complete": False,
            "rules_loaded": 2,
            "findings": [],
            "posture_findings": [],
            "warnings": [{"code": "file-count-limit", "message": "limited"}],
            "stats": {"artifacts_scanned": 0, "artifacts_skipped": 1},
        }

        rendered = render_html_report(report)

        self.assertIn("Analisi incompleta o indeterminata", rendered)
        self.assertNotIn('<span class="empty-mark" aria-hidden="true">✓</span>', rendered)


if __name__ == "__main__":
    unittest.main()
