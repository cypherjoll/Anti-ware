"""Public CLI workflow and exit-code tests."""

from __future__ import annotations

from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from antiware_ios.cli import (
    CLIError,
    EXIT_INTERNAL_ERROR,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    main,
)

from tests.helpers import write_native_rules


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.rules = write_native_rules(
            self.root / "rules.json",
            [
                {
                    "id": "cli-domain",
                    "name": "CLI synthetic domain",
                    "type": "domain",
                    "value": "cli-signal.test",
                    "match": "exact",
                    "severity": "high",
                    "confidence": 90,
                }
            ],
        )

    def test_validate_rules_success_and_invalid_rules_exit_codes(self) -> None:
        output = StringIO()
        errors = StringIO()

        valid_code = main(
            ["validate-rules", str(self.rules)], stdout=output, stderr=errors
        )

        self.assertEqual(valid_code, EXIT_OK)
        self.assertIn("1 regola valida", output.getvalue())
        self.assertEqual(errors.getvalue(), "")

        invalid = self.root / "invalid-rules.json"
        invalid.write_text('{"indicators": [{"type": "unknown"}]}', encoding="utf-8")
        output = StringIO()
        errors = StringIO()
        invalid_code = main(
            ["validate-rules", str(invalid)], stdout=output, stderr=errors
        )

        self.assertEqual(invalid_code, EXIT_INVALID_INPUT)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("Errore:", errors.getvalue())

    def test_scan_with_a_finding_exits_zero_and_writes_json(self) -> None:
        target = self.root / "events.log"
        target.write_text("host=cli-signal.test\n", encoding="utf-8")
        destination = self.root / "scan.json"
        output = StringIO()
        errors = StringIO()

        code = main(
            [
                "scan",
                str(target),
                "--rules",
                str(self.rules),
                "--json",
                str(destination),
                "--no-posture",
            ],
            stdout=output,
            stderr=errors,
        )

        self.assertEqual(code, EXIT_OK)
        self.assertEqual(errors.getvalue(), "")
        self.assertIn("1 indicatore noto", output.getvalue())
        self.assertIn("Report JSON:", output.getvalue())
        decoded = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(decoded["stats"]["ioc_matches"], 1)
        self.assertEqual(decoded["findings"][0]["rule_id"], "cli-domain")

    def test_missing_scan_input_exits_two_without_traceback(self) -> None:
        output = StringIO()
        errors = StringIO()

        code = main(
            ["scan", str(self.root / "missing")], stdout=output, stderr=errors
        )

        self.assertEqual(code, EXIT_INVALID_INPUT)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("input non trovato", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())

    def test_scan_requires_rules_or_explicit_posture_only_mode(self) -> None:
        target = self.root / "event.log"
        target.write_text("synthetic\n", encoding="utf-8")
        errors = StringIO()

        blocked = main(["scan", str(target)], stdout=StringIO(), stderr=errors)
        allowed = main(
            ["scan", str(target), "--posture-only"],
            stdout=StringIO(),
            stderr=StringIO(),
        )
        conflicting_errors = StringIO()
        conflicting = main(
            [
                "scan",
                str(target),
                "--posture-only",
                "--rules",
                str(self.rules),
            ],
            stdout=StringIO(),
            stderr=conflicting_errors,
        )

        self.assertEqual(blocked, EXIT_INVALID_INPUT)
        self.assertIn("--posture-only", errors.getvalue())
        self.assertEqual(allowed, EXIT_OK)
        self.assertEqual(conflicting, EXIT_INVALID_INPUT)
        self.assertIn("non è compatibile", conflicting_errors.getvalue())

    def test_report_cannot_be_written_inside_evidence_directory(self) -> None:
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "event.log").write_text("synthetic\n", encoding="utf-8")
        destination = evidence / "report.json"
        output = StringIO()
        errors = StringIO()

        code = main(
            ["scan", str(evidence), "--json", str(destination), "--posture-only"],
            stdout=output,
            stderr=errors,
        )

        self.assertEqual(code, EXIT_INVALID_INPUT)
        self.assertFalse(destination.exists())
        self.assertIn("directory di evidenza", errors.getvalue())

    def test_existing_report_requires_explicit_force(self) -> None:
        target = self.root / "event.log"
        target.write_text("synthetic\n", encoding="utf-8")
        destination = self.root / "report.json"
        destination.write_text('{"preserve": true}\n', encoding="utf-8")

        errors = StringIO()
        blocked = main(
            ["scan", str(target), "--json", str(destination), "--posture-only"],
            stdout=StringIO(),
            stderr=errors,
        )
        self.assertEqual(blocked, EXIT_INVALID_INPUT)
        self.assertEqual(destination.read_text(encoding="utf-8"), '{"preserve": true}\n')
        self.assertIn("--force", errors.getvalue())

        replaced = main(
            [
                "scan",
                str(target),
                "--json",
                str(destination),
                "--force",
                "--posture-only",
            ],
            stdout=StringIO(),
            stderr=StringIO(),
        )
        self.assertEqual(replaced, EXIT_OK)
        self.assertRegex(
            json.loads(destination.read_text(encoding="utf-8"))["target"],
            r"^input\.log · ref [0-9a-f]{12}$",
        )

    def test_unexpected_cli_boundary_failure_exits_one_and_is_sanitised(self) -> None:
        def explode(*args: object, **kwargs: object) -> int:
            del args, kwargs
            raise RuntimeError("private implementation detail")

        parser = unittest.mock.Mock()
        parser.parse_args.return_value = SimpleNamespace(handler=explode)
        output = StringIO()
        errors = StringIO()

        with patch("antiware_ios.cli.build_parser", return_value=parser):
            code = main(["scan", "ignored"], stdout=output, stderr=errors)

        self.assertEqual(code, EXIT_INTERNAL_ERROR)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("Errore interno inatteso", errors.getvalue())
        self.assertNotIn("private implementation detail", errors.getvalue())

    def test_expected_cli_errors_strip_terminal_controls_and_bidi(self) -> None:
        def reject(*args: object, **kwargs: object) -> int:
            del args, kwargs
            raise CLIError("invalid\x1b[31m value\x07 \u202ereversed \u2066isolated")

        parser = unittest.mock.Mock()
        parser.parse_args.return_value = SimpleNamespace(handler=reject)
        errors = StringIO()

        with patch("antiware_ios.cli.build_parser", return_value=parser):
            code = main(["scan", "ignored"], stdout=StringIO(), stderr=errors)

        self.assertEqual(code, EXIT_INVALID_INPUT)
        for unsafe in ("\x1b", "\x07", "\u202e", "\u2066"):
            self.assertNotIn(unsafe, errors.getvalue())
        self.assertIn("invalid[31m value reversed isolated", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
