"""Local-only IOC and defensive-posture scanner for iOS evidence."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import fnmatch
import hashlib
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
from typing import Any, Iterable, Mapping, Sequence
import unicodedata
from uuid import uuid4
from xml.parsers import expat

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
)
from .rules import (
    MAX_RULES,
    RuleSet,
    _is_public_source,
    _source_name,
    load_rules,
    normalise_indicator,
)


class ScanError(RuntimeError):
    """Raised when a scan cannot safely start or finish."""


class Scanner:
    """Scan local artifacts without networking, telemetry, or remediation."""

    def __init__(
        self,
        rules: RuleSet | Sequence[Rule] | None = None,
        options: ScanOptions | None = None,
    ) -> None:
        self.options = options or ScanOptions()
        loaded = load_rules(self.options.rule_paths) if self.options.rule_paths else RuleSet()
        supplied = tuple(rules.rules if isinstance(rules, RuleSet) else (rules or ()))
        combined_candidates = tuple(loaded.rules) + supplied
        unique: list[Rule] = []
        seen_rule_ids: dict[str, tuple[IndicatorType, str, MatchMode]] = {}
        for rule in combined_candidates:
            normalized_value = normalise_indicator(rule.indicator_type, rule.value)
            if normalized_value != rule.value:
                rule = replace(rule, value=normalized_value)
            signature = (rule.indicator_type, rule.value, rule.match)
            previous = seen_rule_ids.get(rule.id)
            if previous is not None:
                if previous == signature:
                    continue
                raise ScanError(f"conflicting duplicate rule id: {rule.id}")
            seen_rule_ids[rule.id] = signature
            unique.append(rule)
        combined = tuple(unique)
        if len(combined) > MAX_RULES:
            raise ScanError(f"too many rules; limit is {MAX_RULES}")
        packs = list(loaded.metadata.get("packs", [])) if isinstance(loaded.metadata, Mapping) else []
        if isinstance(rules, RuleSet) and isinstance(rules.metadata, Mapping):
            supplied_packs = rules.metadata.get("packs", [])
            if isinstance(supplied_packs, list):
                packs.extend(supplied_packs)
        self.rules = RuleSet(combined, {"packs": packs})
        self._hash_types = {rule.indicator_type for rule in self.rules}

    def scan(self, target: str | Path) -> ScanReport:
        """Scan one directory, ZIP, MVT JSON file, or unencrypted backup."""

        started = _now()
        stats = ScanStats()
        reader = ArtifactReader(target, self.options.limits, stats)
        findings: list[Finding] = []
        posture: list[PostureFinding] = []
        warnings: list[ScanWarning] = []
        incomplete_provenance = sum(
            1 for rule in self.rules if not _rule_has_public_provenance(rule)
        )
        if incomplete_provenance:
            _append_warning(
                warnings,
                ScanWarning(
                    "rule-provenance-incomplete",
                    f"{incomplete_provenance} IOC rule(s) lack a validated public source URL",
                ),
                self.options.limits,
            )
        seen_iocs: set[tuple[str, str]] = set()
        seen_posture: set[tuple[str, str]] = set()
        match_budget = _MatchBudget(self.options.limits.max_match_operations)
        budget_exhausted = False
        try:
            for artifact in reader.iter_artifacts():
                stats.artifacts_scanned += 1
                stats.bytes_scanned += artifact.size
                view, view_warnings = _inspect_artifact(artifact, self.options.limits)
                _extend_warnings(warnings, view_warnings, self.options.limits)
                artifact_hashes = _artifact_hashes(artifact, self._hash_types)
                artifact_ref = _artifact_reference(
                    artifact.logical_path, include_path=self.options.include_paths
                )
                for rule in self.rules:
                    if match_budget.exhausted:
                        _append_warning(
                            warnings,
                            ScanWarning(
                                "match-operation-limit",
                                "IOC matching budget reached; remaining artifacts and rules were not evaluated",
                            ),
                            self.options.limits,
                        )
                        budget_exhausted = True
                        break
                    try:
                        matched, evidence = _rule_matches(
                            rule, artifact, view, artifact_hashes, match_budget
                        )
                    except _MatchOperationLimit:
                        _append_warning(
                            warnings,
                            ScanWarning(
                                "match-operation-limit",
                                "IOC matching budget reached; remaining artifacts and rules were not evaluated",
                            ),
                            self.options.limits,
                        )
                        budget_exhausted = True
                        break
                    key = (rule.id, artifact.logical_path)
                    if not matched or key in seen_iocs:
                        continue
                    seen_iocs.add(key)
                    if len(findings) >= self.options.limits.max_findings:
                        _append_warning(
                            warnings,
                            ScanWarning(
                                "finding-limit",
                                "finding budget reached; scan stopped to bound report size",
                            ),
                            self.options.limits,
                        )
                        budget_exhausted = True
                        break
                    findings.append(_finding(rule, artifact, evidence, artifact_ref))
                if budget_exhausted:
                    break
                if self.options.include_posture:
                    for item in _posture_findings(
                        artifact,
                        view.structured,
                        self.options.limits,
                        artifact_ref,
                    ):
                        key = (item.check_id, item.artifact)
                        if key not in seen_posture:
                            if len(findings) + len(posture) >= self.options.limits.max_findings:
                                _append_warning(
                                    warnings,
                                    ScanWarning(
                                        "finding-limit",
                                        "combined finding budget reached; scan stopped",
                                    ),
                                    self.options.limits,
                                )
                                budget_exhausted = True
                                break
                            seen_posture.add(key)
                            posture.append(item)
                if budget_exhausted:
                    break
        except ArtifactReadError as exc:
            raise ScanError(str(exc)) from exc
        _extend_warnings(warnings, reader.warnings, self.options.limits)
        warnings = [
            ScanWarning(
                item.code,
                item.message,
                _artifact_reference(item.artifact, include_path=self.options.include_paths)
                if item.artifact
                else "",
            )
            for item in warnings
        ]
        warnings.sort(key=lambda item: (item.code, item.artifact, item.message))
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda item: (severity_order.get(item.severity, 5), item.rule_id, item.artifact))
        posture.sort(key=lambda item: (severity_order.get(item.severity, 5), item.check_id, item.artifact))
        stats.ioc_matches = len(findings)
        stats.posture_checks = len(posture)
        stats.warnings = len(warnings)
        coverage_complete = stats.artifacts_scanned > 0 and not warnings and not budget_exhausted
        analysis_status = _analysis_status(
            rules_loaded=len(self.rules),
            findings=len(findings),
            posture=len(posture),
            coverage_complete=coverage_complete,
            include_posture=self.options.include_posture,
        )
        return ScanReport(
            scan_id=str(uuid4()),
            started_at=started,
            completed_at=_now(),
            # Reports are often shared with responders.  Keep the host user
            # directory out of the canonical JSON by default.
            target=_target_reference(Path(target), include_path=self.options.include_paths),
            target_type=reader.target_type,
            rules_loaded=len(self.rules),
            analysis_status=analysis_status,
            coverage_complete=coverage_complete,
            ruleset_sha256=_ruleset_hash(self.rules),
            rule_pack_ids=_rule_pack_ids(self.rules),
            rule_packs=_rule_pack_summaries(self.rules),
            limits=self.options.limits,
            findings=findings,
            posture_findings=posture,
            warnings=warnings,
            stats=stats,
        )


IOSScanner = Scanner


def scan_path(
    target: str | Path,
    rule_paths: Sequence[str | Path] = (),
    include_posture: bool = True,
    limits: ScanLimits | None = None,
    *,
    rules: RuleSet | Sequence[Rule] | None = None,
    include_paths: bool = False,
) -> ScanReport:
    """Convenience API for a complete local scan."""

    options = ScanOptions(
        tuple(Path(path) for path in rule_paths),
        include_posture,
        limits or ScanLimits(),
        include_paths,
    )
    return Scanner(rules, options).scan(target)


class _ArtifactView:
    __slots__ = (
        "text",
        "values",
        "key_values",
        "structured",
        "domains",
        "urls",
        "hash_tokens",
        "tokens",
    )

    def __init__(
        self,
        text: str,
        values: tuple[str, ...],
        key_values: Mapping[str, tuple[str, ...]],
        structured: Any,
        domains: tuple[str, ...],
        urls: tuple[str, ...],
        hash_tokens: frozenset[str],
        tokens: tuple[str, ...],
    ) -> None:
        self.text = text
        self.values = values
        self.key_values = key_values
        self.structured = structured
        self.domains = domains
        self.urls = urls
        self.hash_tokens = hash_tokens
        self.tokens = tokens


def _inspect_artifact(artifact: Artifact, limits: ScanLimits) -> tuple[_ArtifactView, list[ScanWarning]]:
    warnings: list[ScanWarning] = []
    structured: Any = None
    suffix = PurePosixPath(artifact.logical_path).suffix.lower()
    text = _decode_text(artifact.data)
    try:
        if artifact.kind == "json" or suffix == ".json":
            _preflight_json(text, limits)
            structured = json.loads(text)
        elif artifact.kind in {"plist", "configuration-profile"} or suffix in {".plist", ".mobileconfig"}:
            _preflight_plist(artifact.data, limits)
            structured = plistlib.loads(artifact.data)
    except _CandidateLimit as exc:
        warnings.append(ScanWarning(exc.code, exc.message, artifact.logical_path))
    except (
        UnicodeError,
        json.JSONDecodeError,
        plistlib.InvalidFileException,
        expat.ExpatError,
        RecursionError,
        OverflowError,
        ValueError,
        TypeError,
    ):
        warnings.append(ScanWarning("structured-parse-failed", "structured artifact could not be decoded; raw matching was used", artifact.logical_path))

    values: list[str] = []
    keyed: dict[str, list[str]] = {}
    if structured is not None:
        try:
            _collect_values(structured, values, keyed, limits, depth=0, parent_key="")
        except _CandidateLimit as exc:
            warnings.append(ScanWarning(exc.code, exc.message, artifact.logical_path))
    candidate_slots = max(0, limits.max_string_candidates - len(values))
    domains, domains_truncated, domain_occurrences = _domain_candidates(
        text, limit=candidate_slots
    )
    candidate_slots = max(0, candidate_slots - domain_occurrences)
    if domains_truncated:
        warnings.append(
            ScanWarning(
                "domain-candidate-limit",
                "domain candidate budget reached; remaining values were not indexed",
                artifact.logical_path,
            )
        )
    urls_list: list[str] = []
    for match in re.finditer(
        r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"']+", text
    ):
        if len(urls_list) >= candidate_slots:
            warnings.append(
                ScanWarning(
                    "url-candidate-limit",
                    "URL candidate budget reached; remaining values were not indexed",
                    artifact.logical_path,
                )
            )
            break
        urls_list.append(match.group(0).rstrip(".,);]"))
    candidate_slots = max(0, candidate_slots - len(urls_list))
    hash_values: set[str] = set()
    hash_matches = 0
    for match in re.finditer(
        r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])",
        text,
    ):
        if hash_matches >= candidate_slots:
            warnings.append(
                ScanWarning(
                    "hash-candidate-limit",
                    "hash candidate budget reached; remaining values were not indexed",
                    artifact.logical_path,
                )
            )
            break
        hash_matches += 1
        hash_values.add(match.group(0).lower())
    candidate_slots = max(0, candidate_slots - hash_matches)
    tokens: list[str] = []
    # Treat ``=`` as a key/value delimiter.  Keeping it inside the token made
    # plain log records such as ``process=com.example.agent`` invisible to
    # prefix rules because the indexed candidate started with ``process=``.
    token_matches = re.finditer(r"[\w][\w.:/+?&%@-]{0,4095}", text, re.UNICODE)
    for match in token_matches:
        if len(tokens) >= candidate_slots:
            warnings.append(
                ScanWarning(
                    "text-token-limit",
                    "raw text token budget reached; remaining tokens were not indexed",
                    artifact.logical_path,
                )
            )
            break
        tokens.append(match.group(0))
    return _ArtifactView(
        text,
        tuple(values),
        {key: tuple(items) for key, items in keyed.items()},
        structured,
        domains,
        tuple(urls_list),
        frozenset(hash_values),
        tuple(tokens),
    ), warnings


def _rule_matches(
    rule: Rule,
    artifact: Artifact,
    view: _ArtifactView,
    artifact_hashes: Mapping[IndicatorType, str],
    budget: _MatchBudget,
) -> tuple[bool, str]:
    budget.consume()
    budget.consume(rule.value)
    needle = (
        rule.value
        if rule.indicator_type is IndicatorType.URL
        else rule.value.casefold()
    )
    indicator_type = rule.indicator_type
    if indicator_type in {IndicatorType.HASH_MD5, IndicatorType.HASH_SHA1, IndicatorType.HASH_SHA256}:
        digest = artifact_hashes.get(indicator_type, "")
        budget.consume(digest)
        if digest == rule.value:
            return True, "artifact_hash"
        if rule.value in view.hash_tokens:
            return True, "structured_hash_value"
        if _match_candidates(rule, view.values, budget, needle):
            return True, "structured_hash_value"
        return False, ""

    path = artifact.logical_path.replace("\\", "/")
    if indicator_type is IndicatorType.FILE_PATH:
        return _match_candidates(rule, (path,), budget, needle), "artifact_path"
    if indicator_type is IndicatorType.FILE_NAME:
        return _match_candidates(
            rule, (PurePosixPath(path).name,), budget, needle
        ), "artifact_name"

    if indicator_type is IndicatorType.DOMAIN:
        if _match_candidates(rule, view.domains, budget, needle):
            return True, "domain_value"
        return _match_candidates(rule, view.values, budget, needle), "domain_value"

    if indicator_type is IndicatorType.URL:
        if _match_candidates(rule, view.values, budget, needle):
            return True, "url_value"
        return _match_candidates(rule, view.urls, budget, needle), "url_value"

    preferred_keys = {
        IndicatorType.APP_ID: ("bundleidentifier", "bundleid", "applicationidentifier", "applicationid"),
        IndicatorType.CONFIG_PROFILE_ID: ("payloadidentifier", "profileidentifier", "configurationprofileidentifier"),
        IndicatorType.PROCESS: ("process", "processname", "executable", "command", "commandline"),
    }.get(indicator_type, ())
    for key, items in view.key_values.items():
        budget.consume(key)
        compact_key = re.sub(r"[^a-z0-9]", "", key.lower())
        if any(expected in compact_key for expected in preferred_keys):
            if _match_candidates(rule, items, budget, needle):
                return True, "structured_value"
    if _match_candidates(rule, view.values, budget, needle):
        return True, "structured_value"
    if _match_candidates(rule, view.tokens, budget, needle):
        return True, "text_value"
    if rule.match is MatchMode.CONTAINS:
        budget.consume(view.text)
        matched = needle in view.text.casefold()
        return matched, "text_value" if matched else ""
    if rule.match is not MatchMode.EXACT:
        return False, ""
    # Exact text-boundary matching covers logs and SQLite strings without excerpts.
    budget.consume(view.text)
    escaped = re.escape(rule.value)
    matched = bool(
        re.search(
            rf"(?<![A-Za-z0-9_.-]){escaped}(?![A-Za-z0-9_.-])",
            view.text,
            re.IGNORECASE,
        )
    )
    return matched, "text_value" if matched else ""


def _match_candidates(
    rule: Rule,
    candidates: Iterable[str],
    budget: _MatchBudget,
    needle: str,
) -> bool:
    url_rule = rule.indicator_type is IndicatorType.URL
    domain_rule = rule.indicator_type is IndicatorType.DOMAIN
    for candidate in candidates:
        budget.consume(candidate)
        normal = candidate.replace("\\", "/").strip()
        if url_rule:
            try:
                # URL normalisation lower-cases scheme/host while deliberately
                # preserving case-sensitive path and query components.
                normal = normalise_indicator(IndicatorType.URL, candidate)
            except (ValueError, TypeError):
                pass
        elif domain_rule:
            try:
                normal = normalise_indicator(IndicatorType.DOMAIN, candidate)
            except (ValueError, TypeError):
                normal = normal.casefold()
        else:
            normal = normal.casefold()
        if rule.match is MatchMode.EXACT and normal == needle:
            return True
        if rule.match is MatchMode.CONTAINS and needle in normal:
            return True
        if rule.match is MatchMode.PREFIX and normal.startswith(needle):
            return True
        if rule.match is MatchMode.GLOB and fnmatch.fnmatchcase(normal, needle):
            return True
        if rule.match is MatchMode.SUBDOMAIN and (normal == needle or normal.endswith("." + needle)):
            return True
    return False


def _finding(rule: Rule, artifact: Artifact, evidence: str, artifact_ref: str) -> Finding:
    descriptions = {
        "artifact_hash": "The complete artifact digest equals the known IOC hash.",
        "structured_hash_value": "A known IOC hash is present as a value in the artifact.",
        "artifact_path": "The artifact path matches the known IOC path rule.",
        "artifact_name": "The artifact name matches the known IOC filename rule.",
        "domain_value": "The known IOC domain is present with valid domain boundaries.",
        "url_value": "A URL value matches the known IOC rule.",
        "structured_value": "A structured value matches the known IOC rule.",
        "text_value": "The known IOC value is present with token boundaries.",
    }
    detail = descriptions.get(evidence, "The artifact matches the known IOC rule.")
    if rule.description:
        detail = f"{detail} Rule context: {rule.description}"
    try:
        source = _source_name(rule.source)
    except ValueError:
        token = hashlib.sha256(
            str(rule.source).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        source = f"untrusted-source · ref {token}"
    metadata: dict[str, Any] = {
        "evidence_kind": evidence,
        "source": source,
        "family": _safe_metadata_text(rule.family, 256),
        "provenance_complete": _rule_has_public_provenance(rule),
    }
    for key, maximum in (
        ("pack_id", 256),
        ("pack_version", 100),
        ("valid_from", 100),
        ("valid_until", 100),
    ):
        value = _safe_metadata_text(rule.metadata.get(key, ""), maximum)
        if value:
            metadata[key] = value
    external_references = _safe_external_references(
        rule.metadata.get("external_references", [])
    )
    if external_references:
        metadata["external_references"] = external_references
    return Finding(
        rule_id=rule.id,
        rule_name=rule.name,
        indicator_type=rule.indicator_type.value,
        indicator=rule.value,
        artifact=artifact_ref,
        artifact_kind=artifact.kind,
        severity=rule.severity.value,
        confidence=rule.confidence,
        explanation=detail,
        metadata=metadata,
    )


def _safe_metadata_text(value: Any, limit: int) -> str:
    return "".join(
        character
        for character in str(value)
        if unicodedata.category(character) not in {"Cc", "Cf"}
    )[:limit]


def _safe_external_references(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    references: list[dict[str, str]] = []
    for item in raw[:20]:
        if not isinstance(item, Mapping):
            continue
        reference: dict[str, str] = {}
        source_name = item.get("source_name", "")
        if source_name:
            try:
                reference["source_name"] = _source_name(source_name)[:256]
            except ValueError:
                pass
        external_id = _safe_metadata_text(item.get("external_id", ""), 256)
        if external_id:
            reference["external_id"] = external_id
        url = item.get("url", "")
        if url:
            try:
                safe_url = _source_name(url)
            except ValueError:
                safe_url = ""
            if safe_url and _is_public_source(safe_url):
                reference["url"] = safe_url[:1000]
        if reference:
            references.append(reference)
    return references


def _posture_findings(
    artifact: Artifact,
    structured: Any,
    limits: ScanLimits,
    artifact_ref: str,
) -> list[PostureFinding]:
    if structured is None:
        return []
    findings: list[PostureFinding] = []
    if PurePosixPath(artifact.logical_path).stem.lower().endswith("_detected") and bool(structured):
        findings.append(
            PostureFinding(
                check_id="mvt.detected-output",
                title="MVT detected-output records present",
                severity="high",
                status="escalate",
                artifact=artifact_ref,
                explanation=(
                    "This non-empty *_detected.json file appears to contain records that MVT "
                    "flagged during an earlier analysis. Antiware did not independently recreate "
                    "that MVT match."
                ),
                recommendation=(
                    "Preserve the MVT output and its IOC files, verify provenance, and obtain "
                    "qualified forensic review before changing the device."
                ),
                metadata={"heuristic": True, "source_format": "mvt-json"},
            )
        )
    mappings = list(_walk_mappings(structured, max_nodes=limits.max_structured_nodes))
    if not mappings:
        return findings
    payload_types = {
        str(mapping.get("PayloadType", mapping.get("payload_type", ""))).lower()
        for mapping in mappings
    }
    compact_keys = {
        re.sub(r"[^a-z0-9]", "", str(key).lower())
        for mapping in mappings
        for key in mapping
    }
    checks: list[tuple[bool, str, str, str, str, str]] = [
        (
            any("mdm" in item for item in payload_types) or bool({"serverurl", "checkinurl", "signmessage"} & compact_keys),
            "posture.mdm",
            "Mobile-device management profile",
            "medium",
            "The artifact configures or records mobile-device management. This is not proof of compromise, but its owner and purpose should be verified.",
            "Confirm the MDM organisation and remove unknown enrolments through supported iOS management controls.",
        ),
        (
            any("vpn" in item for item in payload_types) or bool({"vpntype", "vpnsubtype", "remoteaddress"} & compact_keys),
            "posture.vpn",
            "VPN configuration",
            "low",
            "The artifact contains VPN configuration capable of routing device traffic.",
            "Verify the VPN provider, server, and whether the configuration is still required.",
        ),
        (
            any("proxy.http.global" in item or "global-http-proxy" in item for item in payload_types)
            or "proxyserver" in compact_keys and "proxytype" in compact_keys,
            "posture.global-proxy",
            "Global proxy configuration",
            "high",
            "The artifact can direct broad device traffic through a configured proxy.",
            "Confirm the proxy is administered by a trusted organisation; remove unknown profiles.",
        ),
        (
            any(
                token in item
                for item in payload_types
                for token in ("security.root", "security.pem", "security.pkcs1", "security.pkcs12")
            ),
            "posture.root-certificate",
            "Installed root certificate payload",
            "high",
            "The artifact contains a root-certificate payload that may extend TLS trust.",
            "Verify the certificate issuer and profile owner; remove any unrecognised trust anchor.",
        ),
        (
            any(_truthy(mapping.get(key)) for mapping in mappings for key in mapping if re.sub(r"[^a-z0-9]", "", str(key).lower()) in {"payloadremovaldisallowed", "isremovaldisallowed", "removaldisallowed"}),
            "posture.removal-disallowed",
            "Profile removal restriction",
            "medium",
            "The artifact indicates that ordinary profile removal may be disallowed.",
            "Verify supervision/MDM ownership and use the organisation's supported unenrolment process.",
        ),
    ]
    findings.extend(
        [
        PostureFinding(
            check_id=check_id,
            title=title,
            severity=severity,
            status="review",
            artifact=artifact_ref,
            explanation=explanation,
            recommendation=recommendation,
            metadata={"heuristic": True},
        )
        for detected, check_id, title, severity, explanation, recommendation in checks
        if detected
        ]
    )
    return findings


def _domain_candidates(
    text: str, *, limit: int
) -> tuple[tuple[str, ...], bool, int]:
    """Extract complete host-like tokens so suffixes cannot partially match."""

    pattern = re.compile(
        r"(?<![\w.-])(?:[\w-]+\.)+[\w-]+\.?(?![\w.-])",
        re.UNICODE,
    )
    candidates: list[str] = []
    seen: set[str] = set()
    occurrences = 0
    for match in pattern.finditer(text):
        if occurrences >= limit:
            return tuple(candidates), True, occurrences
        occurrences += 1
        raw = match.group(0).rstrip(".")
        if "_" in raw:
            continue
        try:
            normalized = normalise_indicator(IndicatorType.DOMAIN, raw)
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            candidates.append(normalized)
    return tuple(candidates), False, occurrences


def _ruleset_hash(rules: RuleSet) -> str:
    canonical = json.dumps(
        [rule.to_dict() for rule in rules.rules],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _artifact_reference(logical_path: str, *, include_path: bool) -> str:
    if include_path:
        return logical_path
    suffix = PurePosixPath(logical_path).suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
        suffix = ""
    token = hashlib.sha256(logical_path.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"artifact{suffix} · ref {token}"


def _target_reference(target: Path, *, include_path: bool) -> str:
    if include_path:
        return str(target.absolute())
    suffix = target.suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
        suffix = ""
    token = hashlib.sha256(
        str(target.absolute()).encode("utf-8", errors="replace")
    ).hexdigest()[:12]
    return f"input{suffix} · ref {token}"


def _append_warning(
    warnings: list[ScanWarning], warning: ScanWarning, limits: ScanLimits
) -> None:
    if warnings and warnings[-1].code == "warning-limit":
        return
    if len(warnings) >= limits.max_warnings - 1:
        warnings.append(
            ScanWarning(
                "warning-limit",
                "warning budget reached; additional warnings were suppressed",
            )
        )
        return
    warnings.append(warning)


def _extend_warnings(
    warnings: list[ScanWarning], additions: Iterable[ScanWarning], limits: ScanLimits
) -> None:
    for warning in additions:
        _append_warning(warnings, warning, limits)
        if warnings and warnings[-1].code == "warning-limit":
            break


def _analysis_status(
    *,
    rules_loaded: int,
    findings: int,
    posture: int,
    coverage_complete: bool,
    include_posture: bool,
) -> str:
    if findings:
        return "indicators_found"
    if posture:
        return "review_required"
    if rules_loaded == 0:
        return "posture_only" if include_posture else "incomplete"
    if not coverage_complete:
        return "incomplete"
    return "no_known_indicators"


def _artifact_hashes(
    artifact: Artifact, indicator_types: set[IndicatorType]
) -> dict[IndicatorType, str]:
    algorithms = {
        IndicatorType.HASH_MD5: "md5",
        IndicatorType.HASH_SHA1: "sha1",
        IndicatorType.HASH_SHA256: "sha256",
    }
    return {
        indicator_type: hashlib.new(algorithm, artifact.data).hexdigest()
        for indicator_type, algorithm in algorithms.items()
        if indicator_type in indicator_types
    }


def _rule_pack_ids(rules: RuleSet) -> list[str]:
    packs = rules.metadata.get("packs", []) if isinstance(rules.metadata, Mapping) else []
    identifiers: list[str] = []
    if isinstance(packs, list):
        for pack in packs:
            if not isinstance(pack, Mapping):
                continue
            identifier = str(pack.get("id", "")).strip()
            if identifier and identifier not in identifiers:
                identifiers.append(identifier)
    return identifiers


def _rule_pack_summaries(rules: RuleSet) -> list[dict[str, Any]]:
    packs = rules.metadata.get("packs", []) if isinstance(rules.metadata, Mapping) else []
    summaries: list[dict[str, Any]] = []
    if not isinstance(packs, list):
        return summaries
    for pack in packs[:100]:
        if not isinstance(pack, Mapping):
            continue
        summary: dict[str, Any] = {}
        for key in ("id", "version", "format", "license", "created_at"):
            value = str(pack.get(key, "")).strip()
            if value:
                summary[key] = value[:500]
        sources = pack.get("sources", [])
        if isinstance(sources, list):
            public_sources: list[str] = []
            for item in sources[:20]:
                try:
                    safe_source = _source_name(item)
                except ValueError:
                    continue
                if _is_public_source(safe_source):
                    public_sources.append(safe_source[:1000])
            if public_sources:
                summary["sources"] = public_sources
        if summary:
            summaries.append(summary)
    return summaries


def _rule_has_public_provenance(rule: Rule) -> bool:
    declared = rule.metadata.get("provenance_complete")
    return declared is not False and _is_public_source(rule.source)


class _CandidateLimit(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _MatchOperationLimit(Exception):
    """Raised before work that would exceed the configured matching budget."""


class _MatchBudget:
    """Count comparisons plus coarse 256-character string work units."""

    __slots__ = ("remaining",)

    def __init__(self, limit: int) -> None:
        self.remaining = limit

    @property
    def exhausted(self) -> bool:
        return self.remaining <= 0

    def consume(self, value: str = "") -> None:
        cost = 1 + len(value) // 256
        if cost > self.remaining:
            self.remaining = 0
            raise _MatchOperationLimit
        self.remaining -= cost


def _preflight_json(text: str, limits: ScanLimits) -> None:
    depth = 0
    nodes = 1
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            nodes += 1
            if depth > limits.max_json_depth:
                raise _CandidateLimit(
                    "structure-depth-limit", "JSON depth limit reached before parsing"
                )
        elif character in "]}":
            depth = max(0, depth - 1)
        elif character in ",:":
            nodes += 1
        if nodes > limits.max_structured_nodes:
            raise _CandidateLimit(
                "structure-node-limit", "JSON node budget reached before parsing"
            )


def _preflight_plist(data: bytes, limits: ScanLimits) -> None:
    if data.startswith(b"bplist00"):
        if len(data) < 40:
            raise plistlib.InvalidFileException()
        object_count = int.from_bytes(data[-24:-16], "big")
        if object_count > limits.max_structured_nodes:
            raise _CandidateLimit(
                "structure-node-limit", "binary plist object budget exceeded"
            )
        return

    depth = [0]
    nodes = [0]
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def start_element(_name: str, _attributes: Mapping[str, str]) -> None:
        depth[0] += 1
        nodes[0] += 1
        if depth[0] > limits.max_json_depth:
            raise _CandidateLimit("structure-depth-limit", "XML plist depth limit exceeded")
        if nodes[0] > limits.max_structured_nodes:
            raise _CandidateLimit("structure-node-limit", "XML plist node budget exceeded")

    def end_element(_name: str) -> None:
        depth[0] -= 1

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.ExternalEntityRefHandler = lambda *_args: 0
    parser.Parse(data, True)


def _collect_values(
    value: Any,
    output: list[str],
    keyed: dict[str, list[str]],
    limits: ScanLimits,
    *,
    depth: int,
    parent_key: str,
) -> None:
    stack: list[tuple[Any, int, str]] = [(value, depth, parent_key)]
    visited = 0
    while stack:
        current, current_depth, current_key = stack.pop()
        visited += 1
        if visited > limits.max_structured_nodes:
            raise _CandidateLimit("structure-node-limit", "structured-data node limit reached")
        if current_depth > limits.max_json_depth:
            raise _CandidateLimit("structure-depth-limit", "structured-data depth limit reached")
        if len(output) >= limits.max_string_candidates:
            raise _CandidateLimit("candidate-count-limit", "structured string-candidate limit reached")
        if isinstance(current, Mapping):
            stack.extend(
                (item, current_depth + 1, str(key))
                for key, item in reversed(tuple(current.items()))
            )
        elif isinstance(current, (list, tuple)):
            stack.extend(
                (item, current_depth + 1, current_key)
                for item in reversed(current)
            )
        elif isinstance(current, (str, int, float)) and not isinstance(current, bool):
            text = str(current)
            if len(text) <= limits.max_file_bytes:
                output.append(text)
                if current_key:
                    keyed.setdefault(current_key, []).append(text)


def _walk_mappings(
    value: Any, *, max_nodes: int
) -> Iterable[Mapping[str, Any]]:
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack and visited < max_nodes:
        current, depth = stack.pop()
        visited += 1
        if depth > 64:
            continue
        if isinstance(current, Mapping):
            yield current
            stack.extend((item, depth + 1) for item in reversed(tuple(current.values())))
        elif isinstance(current, (list, tuple)):
            stack.extend((item, depth + 1) for item in reversed(current))


def _decode_text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, (int, str)) and str(value).strip().lower() in {"1", "true", "yes"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
