"""Rule-loader tests for the native and supported STIX 2 formats."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from antiware_ios.models import IndicatorType, MatchMode, Severity
from antiware_ios.rules import RuleLoadError, load_rules

from tests.helpers import write_native_rules, write_stix_bundle


class RuleLoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_rule_directory_enumeration_stops_at_the_file_limit(self) -> None:
        directory = self.root / "many-rules"
        directory.mkdir()
        for index in range(3):
            write_native_rules(
                directory / f"pack-{index}.json",
                [
                    {
                        "id": f"rule-{index}",
                        "type": "domain",
                        "value": f"rule-{index}.test",
                    }
                ],
            )

        with patch("antiware_ios.rules.MAX_RULE_FILES", 2):
            with self.assertRaisesRegex(RuleLoadError, "too many rule files"):
                load_rules(directory)

    def test_multi_value_expansion_is_bounded_before_rule_objects_accumulate(self) -> None:
        path = write_native_rules(
            self.root / "expanded.json",
            [
                {
                    "id": "expanded",
                    "type": "domain",
                    "values": ["one.test", "two.test", "three.test"],
                }
            ],
        )

        with patch("antiware_ios.rules.MAX_RULES", 2):
            with self.assertRaisesRegex(RuleLoadError, "expanded native indicators"):
                load_rules(path)

    def test_rule_sources_remove_local_paths_queries_and_credentials(self) -> None:
        local = write_native_rules(
            self.root / "local-source.json",
            [
                {
                    "id": "local-source",
                    "type": "domain",
                    "value": "local-source.test",
                    "source": r"C:\Users\Synthetic Person\Secret Case\source.json",
                }
            ],
        )
        public = write_native_rules(
            self.root / "public-source.json",
            [
                {
                    "id": "public-source",
                    "type": "domain",
                    "value": "public-source.test",
                    "source": "https://research.test/advisory?token=synthetic",
                }
            ],
        )
        credentialed = write_native_rules(
            self.root / "credentialed-source.json",
            [
                {
                    "id": "credentialed-source",
                    "type": "domain",
                    "value": "credentialed-source.test",
                    "source": "https://user:secret@research.test/advisory",
                }
            ],
        )

        local_rule = load_rules(local).rules[0]
        public_rule = load_rules(public).rules[0]

        self.assertRegex(local_rule.source, r"^local-source\.json · ref [0-9a-f]{12}$")
        self.assertNotIn("Synthetic Person", local_rule.source)
        self.assertFalse(local_rule.metadata["provenance_complete"])
        self.assertEqual(public_rule.source, "https://research.test/advisory")
        self.assertTrue(public_rule.metadata["provenance_complete"])
        with self.assertRaisesRegex(RuleLoadError, "must not contain credentials"):
            load_rules(credentialed)

    def test_native_loader_normalises_values_and_preserves_pack_metadata(self) -> None:
        path = write_native_rules(
            self.root / "native.json",
            [
                {
                    "id": "synthetic-domain",
                    "name": "Synthetic domain",
                    "type": "domain",
                    "values": ["Signal.TEST.", "child.signal.test"],
                    "match": "exact",
                    "severity": "medium",
                    "confidence": 73,
                    "tags": ["synthetic"],
                }
            ],
        )

        loaded = load_rules(path)

        self.assertEqual(len(loaded), 2)
        self.assertEqual(
            [rule.id for rule in loaded],
            ["synthetic-domain:1", "synthetic-domain:2"],
        )
        self.assertEqual(
            [rule.value for rule in loaded],
            ["signal.test", "child.signal.test"],
        )
        self.assertTrue(
            all(rule.indicator_type is IndicatorType.DOMAIN for rule in loaded)
        )
        self.assertTrue(all(rule.match is MatchMode.EXACT for rule in loaded))
        self.assertTrue(all(rule.severity is Severity.MEDIUM for rule in loaded))
        self.assertEqual(loaded.metadata["packs"][0]["id"], "synthetic-pack")

    def test_stix2_loader_accepts_a_supported_single_value_pattern(self) -> None:
        path = write_stix_bundle(
            self.root / "indicators.stix2",
            [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--00000000-0000-4000-8000-000000000002",
                    "name": "Synthetic STIX domain",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'beacon.test']",
                    "labels": ["high", "synthetic"],
                    "confidence": 88,
                }
            ],
        )

        loaded = load_rules(path)

        self.assertEqual(len(loaded), 1)
        rule = loaded.rules[0]
        self.assertEqual(rule.indicator_type, IndicatorType.DOMAIN)
        self.assertEqual(rule.value, "beacon.test")
        self.assertEqual(rule.match, MatchMode.SUBDOMAIN)
        self.assertEqual(rule.severity, Severity.HIGH)
        self.assertEqual(rule.confidence, 88)
        self.assertEqual(loaded.metadata["packs"][0]["format"], "stix2")

    def test_malformed_and_structurally_invalid_stix_are_rejected(self) -> None:
        malformed = self.root / "malformed.json"
        malformed.write_text("{not-json", encoding="utf-8")
        invalid = self.root / "invalid.stix2"
        invalid.write_text(
            json.dumps({"type": "bundle", "objects": {"not": "an array"}}),
            encoding="utf-8",
        )

        with self.assertRaises(RuleLoadError):
            load_rules(malformed)
        with self.assertRaisesRegex(RuleLoadError, "objects must be an array"):
            load_rules(invalid)

    def test_compound_stix_expression_is_rejected_not_partially_evaluated(self) -> None:
        compound = write_stix_bundle(
            self.root / "compound.stix2",
            [
                {
                    "type": "indicator",
                    "id": "indicator--00000000-0000-4000-8000-000000000003",
                    "pattern_type": "stix",
                    "pattern": (
                        "[domain-name:value = 'one.test' OR "
                        "domain-name:value = 'two.test']"
                    ),
                }
            ],
        )

        with self.assertRaisesRegex(RuleLoadError, "compound STIX"):
            load_rules(compound)

    def test_unsupported_pattern_type_and_fractional_confidence_fail_closed(self) -> None:
        unsupported = write_stix_bundle(
            self.root / "unsupported.stix2",
            [
                {
                    "type": "indicator",
                    "id": "indicator--00000000-0000-4000-8000-000000000004",
                    "pattern_type": "sigma",
                    "pattern": "[domain-name:value = 'signal.test']",
                }
            ],
        )
        fractional = write_native_rules(
            self.root / "fractional.json",
            [
                {
                    "id": "fractional-confidence",
                    "type": "domain",
                    "value": "signal.test",
                    "confidence": 0.9,
                }
            ],
        )

        with self.assertRaisesRegex(RuleLoadError, "pattern_type"):
            load_rules(unsupported)
        with self.assertRaisesRegex(RuleLoadError, "integer"):
            load_rules(fractional)

    def test_unsupported_schema_and_oversized_indicator_are_rejected(self) -> None:
        schema = self.root / "schema.json"
        schema.write_text(
            json.dumps({"schema_version": 99, "rules": []}), encoding="utf-8"
        )
        oversized = write_native_rules(
            self.root / "oversized.json",
            [{"id": "too-long", "type": "text", "value": "x" * 4097}],
        )

        with self.assertRaisesRegex(RuleLoadError, "schema_version"):
            load_rules(schema)
        with self.assertRaisesRegex(RuleLoadError, "exceeds"):
            load_rules(oversized)

    def test_stix_literal_keywords_revocation_and_provenance_are_handled(self) -> None:
        path = write_stix_bundle(
            self.root / "provenance.stix2",
            [
                {
                    "type": "indicator",
                    "id": "indicator--00000000-0000-4000-8000-000000000005",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'and.test']",
                    "valid_from": "2026-01-01T00:00:00Z",
                    "external_references": [
                        {
                            "source_name": "Synthetic research",
                            "url": "https://research.example.test/advisory",
                        }
                    ],
                },
                {
                    "type": "indicator",
                    "id": "indicator--00000000-0000-4000-8000-000000000006",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'revoked.test']",
                    "revoked": True,
                },
            ],
        )

        loaded = load_rules(path)

        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded.rules[0].value, "and.test")
        self.assertEqual(
            loaded.rules[0].source, "https://research.example.test/advisory"
        )
        self.assertEqual(
            loaded.rules[0].metadata["valid_from"], "2026-01-01T00:00:00Z"
        )

    def test_conflicting_ids_and_non_hex_hashes_are_rejected(self) -> None:
        duplicate = write_native_rules(
            self.root / "duplicate.json",
            [
                {"id": "same-id", "type": "domain", "value": "one.test"},
                {"id": "same-id", "type": "domain", "value": "two.test"},
            ],
        )
        bad_hash = write_native_rules(
            self.root / "bad-hash.json",
            [{"id": "bad-hash", "type": "sha256", "value": "gg" * 32}],
        )

        with self.assertRaisesRegex(RuleLoadError, "duplicate"):
            load_rules(duplicate)
        with self.assertRaisesRegex(RuleLoadError, "hexadecimal"):
            load_rules(bad_hash)


if __name__ == "__main__":
    unittest.main()
