"""IOC matching and defensive-posture tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import plistlib
import tempfile
import unittest

from antiware_ios.models import IndicatorType, MatchMode, Rule, ScanLimits, Severity
from antiware_ios.rules import RuleSet
from antiware_ios.scanner import scan_path


def synthetic_rule(
    rule_id: str,
    indicator_type: IndicatorType,
    value: str,
    *,
    match: MatchMode = MatchMode.EXACT,
) -> Rule:
    return Rule(
        id=rule_id,
        name=f"Synthetic {rule_id}",
        indicator_type=indicator_type,
        value=value,
        match=match,
        severity=Severity.HIGH,
        confidence=90,
        source="synthetic-test",
        tags=("synthetic",),
    )


class ScannerMatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_domain_exact_and_subdomain_modes_respect_dns_boundaries(self) -> None:
        (self.root / "exact.log").write_text(
            "request host=signal.test completed\n", encoding="utf-8"
        )
        (self.root / "child.log").write_text(
            "request host=child.signal.test completed\n", encoding="utf-8"
        )
        (self.root / "left-boundary.log").write_text(
            "request host=notsignal.test completed\n", encoding="utf-8"
        )
        (self.root / "right-boundary.log").write_text(
            "request host=signal.test.example.test completed\n", encoding="utf-8"
        )

        exact = scan_path(
            self.root,
            rules=[
                synthetic_rule(
                    "domain-exact",
                    IndicatorType.DOMAIN,
                    "signal.test",
                    match=MatchMode.EXACT,
                )
            ],
            include_posture=False,
            include_paths=True,
        )
        subdomain = scan_path(
            self.root,
            rules=[
                synthetic_rule(
                    "domain-subdomain",
                    IndicatorType.DOMAIN,
                    "signal.test",
                    match=MatchMode.SUBDOMAIN,
                )
            ],
            include_posture=False,
            include_paths=True,
        )

        self.assertEqual(
            {finding.artifact for finding in exact.findings},
            {"exact.log"},
        )
        self.assertEqual(
            {finding.artifact for finding in subdomain.findings},
            {"exact.log", "child.log"},
        )

    def test_exact_url_is_found_as_a_token_inside_a_log_line(self) -> None:
        log = self.root / "network.log"
        log.write_text(
            "event=request url=https://collector.test/check?id=7 status=blocked\n",
            encoding="utf-8",
        )
        rule = synthetic_rule(
            "url-in-log",
            IndicatorType.URL,
            "https://collector.test/check?id=7",
        )

        report = scan_path(log, rules=[rule], include_posture=False)

        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].metadata["evidence_kind"], "url_value")
        self.assertNotIn("status=blocked", report.findings[0].to_dict().values())

    def test_unicode_fqdn_custom_url_and_prefix_modes_are_normalised(self) -> None:
        log = self.root / "normalization.log"
        log.write_text(
            "host=täst.test. url=custom+app://collector.test/path "
            "process=com.synthetic.agentd\n",
            encoding="utf-8",
        )
        rules = [
            synthetic_rule(
                "unicode-domain", IndicatorType.DOMAIN, "xn--tst-qla.test"
            ),
            synthetic_rule(
                "custom-url",
                IndicatorType.URL,
                "custom+app://collector.test/path",
            ),
            synthetic_rule(
                "process-prefix",
                IndicatorType.PROCESS,
                "com.synthetic.",
                match=MatchMode.PREFIX,
            ),
        ]

        report = scan_path(log, rules=rules, include_posture=False)

        self.assertEqual(
            {finding.rule_id for finding in report.findings},
            {"unicode-domain", "custom-url", "process-prefix"},
        )

    def test_exact_url_preserves_case_sensitive_path_and_query(self) -> None:
        artifact = self.root / "url-case.log"
        artifact.write_text("url=https://case.test/Payload?Mode=One\n", encoding="utf-8")
        rules = [
            synthetic_rule(
                "case-hit",
                IndicatorType.URL,
                "https://CASE.TEST/Payload?Mode=One",
            ),
            synthetic_rule(
                "case-miss",
                IndicatorType.URL,
                "https://case.test/payload?mode=one",
            ),
        ]

        report = scan_path(artifact, rules=rules, include_posture=False)

        self.assertEqual(
            [finding.rule_id for finding in report.findings], ["case-hit"]
        )

    def test_candidate_index_uses_one_shared_budget_and_marks_partial_coverage(self) -> None:
        artifact = self.root / "candidate-budget.log"
        artifact.write_text(
            "first.test second.test third.test\n", encoding="utf-8"
        )
        report = scan_path(
            artifact,
            rules=[
                synthetic_rule("third", IndicatorType.DOMAIN, "third.test")
            ],
            include_posture=False,
            limits=ScanLimits(max_string_candidates=1),
        )

        self.assertEqual(report.findings, [])
        self.assertIn(
            "domain-candidate-limit", [warning.code for warning in report.warnings]
        )
        self.assertFalse(report.coverage_complete)

    def test_duplicate_domains_consume_candidate_budget(self) -> None:
        artifact = self.root / "duplicate-domain-budget.log"
        artifact.write_text(
            "duplicate.test duplicate.test duplicate.test target.test\n",
            encoding="utf-8",
        )
        report = scan_path(
            artifact,
            rules=[
                synthetic_rule("target", IndicatorType.DOMAIN, "target.test")
            ],
            include_posture=False,
            limits=ScanLimits(max_string_candidates=2),
        )

        self.assertEqual(report.findings, [])
        self.assertIn(
            "domain-candidate-limit", [warning.code for warning in report.warnings]
        )

    def test_programmatic_sources_are_revalidated_and_minimized_in_reports(self) -> None:
        artifact = self.root / "source-privacy.log"
        artifact.write_text("source-privacy.test\n", encoding="utf-8")
        rule = Rule(
            id="source-privacy",
            name="Synthetic source privacy",
            indicator_type=IndicatorType.DOMAIN,
            value="source-privacy.test",
            source="person@example.test",
            metadata={
                "provenance_complete": True,
                "external_references": [
                    {
                        "source_name": "Synthetic private reference",
                        "url": "https://user:secret@research.test/private?token=hidden",
                    },
                    {
                        "source_name": "Synthetic public reference",
                        "url": "https://research.test/advisory?token=synthetic",
                    },
                ],
            },
        )
        rules = RuleSet(
            (rule,),
            {
                "packs": [
                    {
                        "id": "programmatic-pack",
                        "sources": [
                            "https://user:secret@research.test/advisory",
                            "https://research.test/advisory?token=synthetic",
                        ],
                    }
                ]
            },
        )

        report = scan_path(
            artifact, rules=rules, include_posture=False
        )
        encoded = report.to_json()

        self.assertNotIn("person@example.test", encoded)
        self.assertNotIn("user:secret", encoded)
        self.assertNotIn("token=synthetic", encoded)
        self.assertNotIn("token=hidden", encoded)
        self.assertIn("https://research.test/advisory", encoded)
        self.assertFalse(
            report.findings[0].metadata["provenance_complete"]
        )
        self.assertIn(
            "rule-provenance-incomplete",
            [warning.code for warning in report.warnings],
        )

    def test_whole_artifact_sha256_match(self) -> None:
        content = b"entirely synthetic artifact bytes\n"
        artifact = self.root / "sample.bin"
        artifact.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        rule = synthetic_rule(
            "sha256-artifact",
            IndicatorType.HASH_SHA256,
            digest,
        )

        report = scan_path(artifact, rules=[rule], include_posture=False)

        self.assertEqual(len(report.findings), 1)
        self.assertEqual(
            report.findings[0].metadata["evidence_kind"], "artifact_hash"
        )
        self.assertEqual(report.findings[0].indicator, digest)

    def test_profile_posture_detects_mdm_vpn_global_proxy_and_root_certificate(self) -> None:
        profile = {
            "PayloadType": "Configuration",
            "PayloadIdentifier": "test.synthetic.profile",
            "PayloadContent": [
                {
                    "PayloadType": "com.apple.mdm",
                    "ServerURL": "https://management.test/device",
                    "CheckInURL": "https://management.test/checkin",
                },
                {
                    "PayloadType": "com.apple.vpn.managed",
                    "VPNType": "IKEv2",
                    "RemoteAddress": "vpn.test",
                },
                {
                    "PayloadType": "com.apple.proxy.http.global",
                    "ProxyType": "Manual",
                    "ProxyServer": "proxy.test",
                },
                {
                    "PayloadType": "com.apple.security.root",
                    "PayloadContent": b"synthetic certificate bytes",
                },
            ],
        }
        path = self.root / "synthetic.mobileconfig"
        path.write_bytes(plistlib.dumps(profile, sort_keys=True))

        report = scan_path(path, include_posture=True)

        self.assertEqual(
            {item.check_id for item in report.posture_findings},
            {
                "posture.mdm",
                "posture.vpn",
                "posture.global-proxy",
                "posture.root-certificate",
            },
        )
        self.assertTrue(
            all(item.status == "review" for item in report.posture_findings)
        )
        self.assertEqual(report.stats.posture_checks, 4)

    def test_nonempty_mvt_detected_output_is_escalated_without_copying_records(self) -> None:
        path = self.root / "messages_detected.json"
        path.write_text(
            json.dumps([{"private_message": "never copy this into the report"}]),
            encoding="utf-8",
        )

        report = scan_path(path, include_posture=True)
        encoded = report.to_json()

        self.assertEqual(
            [item.check_id for item in report.posture_findings],
            ["mvt.detected-output"],
        )
        self.assertNotIn("private_message", encoded)
        self.assertNotIn("never copy", encoded)

    def test_report_omits_absolute_target_and_records_reproducibility_fields(self) -> None:
        artifact = self.root / "event.log"
        artifact.write_text("host=signal.test\n", encoding="utf-8")
        report = scan_path(
            artifact,
            rules=[synthetic_rule("signal", IndicatorType.DOMAIN, "signal.test")],
            include_posture=False,
        )
        decoded = report.to_dict()

        self.assertRegex(decoded["target"], r"^input\.log · ref [0-9a-f]{12}$")
        self.assertNotIn("event.log", report.to_json())
        self.assertNotIn(str(self.root), report.to_json())
        self.assertRegex(decoded["ruleset_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(decoded["tool_version"], "0.1.0")
        self.assertEqual(decoded["limits"]["max_files"], 50_000)

    def test_empty_or_ruleless_scans_are_never_reported_as_no_indicators(self) -> None:
        empty = self.root / "empty"
        empty.mkdir()
        with_rules = scan_path(
            empty,
            rules=[synthetic_rule("signal", IndicatorType.DOMAIN, "signal.test")],
            include_posture=False,
        )
        artifact = self.root / "event.log"
        artifact.write_text("synthetic\n", encoding="utf-8")
        posture_only = scan_path(artifact, include_posture=True)

        self.assertEqual(with_rules.analysis_status, "incomplete")
        self.assertFalse(with_rules.coverage_complete)
        self.assertEqual(posture_only.analysis_status, "posture_only")
        self.assertTrue(posture_only.coverage_complete)

    def test_finding_budget_stops_report_growth_and_marks_partial_coverage(self) -> None:
        artifact = self.root / "finding-budget.log"
        artifact.write_text("host=budget.test\n", encoding="utf-8")
        rules = [
            synthetic_rule("budget-one", IndicatorType.DOMAIN, "budget.test"),
            synthetic_rule("budget-two", IndicatorType.DOMAIN, "budget.test"),
        ]

        report = scan_path(
            artifact,
            rules=rules,
            include_posture=False,
            limits=ScanLimits(max_findings=1),
        )

        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.stats.ioc_matches, 1)
        self.assertIn("finding-limit", [warning.code for warning in report.warnings])
        self.assertFalse(report.coverage_complete)

    def test_match_operation_budget_prevents_unevaluated_rule_from_matching(self) -> None:
        artifact = self.root / "operation-budget.log"
        artifact.write_text("host=second.test\n", encoding="utf-8")
        rules = [
            synthetic_rule("first-miss", IndicatorType.DOMAIN, "first.test"),
            synthetic_rule("second-hit", IndicatorType.DOMAIN, "second.test"),
        ]

        report = scan_path(
            artifact,
            rules=rules,
            include_posture=False,
            limits=ScanLimits(max_match_operations=1),
        )

        self.assertEqual(report.findings, [])
        self.assertIn(
            "match-operation-limit", [warning.code for warning in report.warnings]
        )
        self.assertFalse(report.coverage_complete)
        self.assertEqual(report.analysis_status, "incomplete")

    def test_deeply_nested_json_hits_preflight_depth_limit_without_recursion(self) -> None:
        artifact = self.root / "deep.json"
        artifact.write_text(
            "[" * 2_000 + '"deep.test"' + "]" * 2_000,
            encoding="utf-8",
        )
        rule = synthetic_rule("deep-text", IndicatorType.TEXT, "deep.test")

        report = scan_path(
            artifact,
            rules=[rule],
            include_posture=False,
            limits=ScanLimits(max_json_depth=8),
        )

        self.assertEqual([finding.rule_id for finding in report.findings], ["deep-text"])
        self.assertIn(
            "structure-depth-limit", [warning.code for warning in report.warnings]
        )
        self.assertFalse(report.coverage_complete)


if __name__ == "__main__":
    unittest.main()
