"""Load native JSON and the defensive STIX 2 indicator subset used by MVT."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import stat
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit
import unicodedata

from .models import IndicatorType, MatchMode, Rule, Severity


class RuleLoadError(ValueError):
    """Raised when a local rule document is malformed or unsupported."""


MAX_RULE_FILES = 100
MAX_RULES = 25_000
MAX_VALUES_PER_RULE = 10_000
MAX_INDICATOR_CHARS = 4096
MAX_RULE_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_RULE_BYTES = 50 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class RuleSet:
    """A collection of normalised rules plus non-executable pack metadata."""

    rules: tuple[Rule, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)


_TYPE_ALIASES: dict[str, IndicatorType] = {
    "domain": IndicatorType.DOMAIN,
    "domain_name": IndicatorType.DOMAIN,
    "url": IndicatorType.URL,
    "uri": IndicatorType.URL,
    "path": IndicatorType.FILE_PATH,
    "file_path": IndicatorType.FILE_PATH,
    "filename": IndicatorType.FILE_NAME,
    "file_name": IndicatorType.FILE_NAME,
    "md5": IndicatorType.HASH_MD5,
    "hash_md5": IndicatorType.HASH_MD5,
    "sha1": IndicatorType.HASH_SHA1,
    "sha-1": IndicatorType.HASH_SHA1,
    "hash_sha1": IndicatorType.HASH_SHA1,
    "sha256": IndicatorType.HASH_SHA256,
    "sha-256": IndicatorType.HASH_SHA256,
    "hash": IndicatorType.HASH_SHA256,
    "hash_sha256": IndicatorType.HASH_SHA256,
    "process": IndicatorType.PROCESS,
    "process_name": IndicatorType.PROCESS,
    "app_id": IndicatorType.APP_ID,
    "application_id": IndicatorType.APP_ID,
    "bundle": IndicatorType.APP_ID,
    "bundle_id": IndicatorType.APP_ID,
    "configuration_profile_id": IndicatorType.CONFIG_PROFILE_ID,
    "config_profile_id": IndicatorType.CONFIG_PROFILE_ID,
    "profile_id": IndicatorType.CONFIG_PROFILE_ID,
    "text": IndicatorType.TEXT,
}

_STIX_ATOM = re.compile(
    r"(?P<object>[A-Za-z0-9_-]+)\s*:\s*(?P<property>[A-Za-z0-9_.\-\[\]'\"]+)"
    r"\s*=\s*(?P<quote>['\"])(?P<value>(?:\\.|(?!\3).)*)\3"
)


def load_rules(paths: str | Path | Sequence[str | Path]) -> RuleSet:
    """Load one or more local JSON rule files.

    Directories are expanded to their immediate ``*.json`` children.  No URLs
    are fetched: provenance URLs remain inert metadata.
    """

    if isinstance(paths, (str, Path)):
        candidates: list[Path] = [Path(paths)]
    else:
        candidates = [Path(path) for path in paths]
    expanded: list[Path] = []
    for candidate in candidates:
        if candidate.is_dir():
            bounded_children: list[Path] = []
            for child in candidate.glob("*.json"):
                if len(expanded) + len(bounded_children) >= MAX_RULE_FILES:
                    raise RuleLoadError(
                        f"too many rule files; limit is {MAX_RULE_FILES}"
                    )
                bounded_children.append(child)
            expanded.extend(sorted(bounded_children))
        else:
            if len(expanded) >= MAX_RULE_FILES:
                raise RuleLoadError(f"too many rule files; limit is {MAX_RULE_FILES}")
            expanded.append(candidate)
    if len(expanded) > MAX_RULE_FILES:
        raise RuleLoadError(f"too many rule files; limit is {MAX_RULE_FILES}")

    all_rules: list[Rule] = []
    packs: list[Mapping[str, Any]] = []
    seen: dict[str, tuple[IndicatorType, str, MatchMode]] = {}
    total_rule_bytes = 0
    for path in expanded:
        try:
            source_text, source_bytes = _read_rule_text(path)
            total_rule_bytes += source_bytes
            if total_rule_bytes > MAX_TOTAL_RULE_BYTES:
                raise RuleLoadError(
                    f"combined rule files exceed {MAX_TOTAL_RULE_BYTES // (1024 * 1024)} MiB"
                )
            document = json.loads(source_text)
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise RuleLoadError(f"cannot load rule file {path}: {exc}") from exc
        # Keep host filesystem paths out of findings and public reports.  The
        # pack identifier/hash in the report provides reproducible provenance.
        # The host filename is not provenance and may itself contain case or
        # person identifiers, so it never enters the shareable report.
        rules, metadata = parse_rule_document(document, source="local-rule")
        if len(all_rules) + len(rules) > MAX_RULES:
            raise RuleLoadError(f"too many indicators; combined limit is {MAX_RULES}")
        packs.append(metadata)
        for rule in rules:
            signature = (rule.indicator_type, rule.value, rule.match)
            previous = seen.get(rule.id)
            if previous is not None:
                if previous == signature:
                    continue
                raise RuleLoadError(f"conflicting duplicate rule id: {rule.id}")
            seen[rule.id] = signature
            all_rules.append(rule)
    return RuleSet(tuple(all_rules), {"packs": packs})


def parse_rule_document(document: Any, *, source: str = "local-rule") -> tuple[list[Rule], Mapping[str, Any]]:
    """Parse a decoded native v1 document or STIX 2 bundle."""

    if isinstance(document, Mapping) and document.get("type") == "bundle":
        return _parse_stix_bundle(document, source)
    if isinstance(document, list):
        entries = document
        pack: Mapping[str, Any] = {}
    elif isinstance(document, Mapping):
        schema_version = document.get("schema_version", 1)
        if schema_version not in (1, "1", "1.0"):
            raise RuleLoadError(f"unsupported native schema_version: {schema_version!r}")
        raw_entries = document.get("indicators", document.get("rules"))
        if not isinstance(raw_entries, list):
            raise RuleLoadError("native document must contain an indicators or rules array")
        entries = raw_entries
        raw_pack = document.get("pack", {})
        pack = dict(raw_pack) if isinstance(raw_pack, Mapping) else {}
    else:
        raise RuleLoadError("rule document must be a JSON object or array")
    if len(entries) > MAX_RULES:
        raise RuleLoadError(f"too many native rule entries; limit is {MAX_RULES}")

    rules: list[Rule] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise RuleLoadError(f"indicator #{index + 1} must be an object")
        values = entry.get("values", entry.get("value", entry.get("indicator")))
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list) or not values:
            raise RuleLoadError(f"indicator #{index + 1} has no value")
        if len(values) > MAX_VALUES_PER_RULE:
            raise RuleLoadError(
                f"indicator #{index + 1} has too many values; limit is {MAX_VALUES_PER_RULE}"
            )
        if any(not isinstance(item, str) for item in values):
            raise RuleLoadError(f"indicator #{index + 1} values must be strings")
        type_name = str(entry.get("type", entry.get("indicator_type", ""))).lower().replace("-", "_")
        indicator_type = _TYPE_ALIASES.get(type_name)
        if indicator_type is None:
            raise RuleLoadError(f"indicator #{index + 1} has unsupported type {type_name!r}")
        raw_tags = entry.get("tags", [])
        if not isinstance(raw_tags, list):
            raise RuleLoadError(f"indicator #{index + 1} tags must be an array")
        tags = tuple(str(item) for item in raw_tags if isinstance(item, (str, int)))
        for value_index, raw_value in enumerate(values):
            if len(rules) >= MAX_RULES:
                raise RuleLoadError(
                    f"expanded native indicators exceed the limit of {MAX_RULES}"
                )
            value_type = indicator_type
            if type_name == "hash":
                value_type = _hash_type(raw_value.strip())
            value = normalise_indicator(value_type, str(raw_value))
            rule_id = str(entry.get("id", f"native-{index + 1}"))
            if len(values) > 1:
                rule_id = f"{rule_id}:{value_index + 1}"
            pack_source = _first_pack_source(pack)
            declared_source = entry.get("source")
            selected_source = (
                declared_source
                if declared_source not in (None, "")
                else pack_source or source
            )
            metadata = {
                "license": _metadata_text(pack.get("license", ""), 256),
                "pack_id": _metadata_text(pack.get("id", ""), 256),
                "pack_version": _metadata_text(pack.get("version", ""), 100),
                "provenance_complete": _is_public_source(selected_source),
            }
            match_mode = _enum(
                MatchMode,
                entry.get("match", _default_match(value_type)),
                "match",
            )
            if not _match_allowed(value_type, match_mode):
                raise RuleLoadError(
                    f"match mode {match_mode.value!r} is incompatible with {value_type.value}"
                )
            rules.append(
                Rule(
                    id=rule_id,
                    name=str(entry.get("name", entry.get("family", rule_id))),
                    indicator_type=value_type,
                    value=value,
                    match=match_mode,
                    severity=_enum(Severity, entry.get("severity", "high"), "severity"),
                    confidence=_bounded_int(entry.get("confidence", 80)),
                    description=str(entry.get("description", "")),
                    source=_source_name(selected_source),
                    family=str(entry.get("family", "")),
                    tags=tags,
                    metadata=metadata,
                )
            )
    return rules, {"format": "native-v1", **_safe_pack_metadata(pack)}


def normalise_indicator(indicator_type: IndicatorType, raw: str) -> str:
    """Return the canonical value used by both loader and matcher."""

    value = raw.strip()
    if not value:
        raise RuleLoadError("indicator values cannot be empty")
    if len(value) > MAX_INDICATOR_CHARS:
        raise RuleLoadError(f"indicator value exceeds {MAX_INDICATOR_CHARS} characters")
    if indicator_type is IndicatorType.DOMAIN:
        value = value.rstrip(".").lower()
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise RuleLoadError(f"invalid domain indicator {raw!r}") from exc
    elif indicator_type is IndicatorType.URL:
        parts = urlsplit(value)
        if not parts.scheme or not parts.netloc:
            raise RuleLoadError(f"URL indicator must be absolute: {raw!r}")
        if parts.username is not None or parts.password is not None:
            raise RuleLoadError("URL indicators cannot contain user credentials")
        host = (parts.hostname or "").lower()
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise RuleLoadError(f"invalid URL indicator {raw!r}") from exc
        try:
            port_number = parts.port
        except ValueError as exc:
            raise RuleLoadError(f"invalid URL port in {raw!r}") from exc
        port = f":{port_number}" if port_number else ""
        rendered_host = f"[{host}]" if ":" in host else host
        value = urlunsplit((parts.scheme.lower(), f"{rendered_host}{port}", parts.path or "/", parts.query, ""))
    elif indicator_type in {IndicatorType.FILE_PATH, IndicatorType.FILE_NAME}:
        value = value.replace("\\", "/")
    elif indicator_type in {IndicatorType.HASH_MD5, IndicatorType.HASH_SHA1, IndicatorType.HASH_SHA256}:
        required = {IndicatorType.HASH_MD5: 32, IndicatorType.HASH_SHA1: 40, IndicatorType.HASH_SHA256: 64}[indicator_type]
        if not re.fullmatch(rf"[0-9a-fA-F]{{{required}}}", value):
            raise RuleLoadError(f"{indicator_type.value} requires {required} hexadecimal characters")
        value = value.lower()
    return value


def _parse_stix_bundle(document: Mapping[str, Any], source: str) -> tuple[list[Rule], Mapping[str, Any]]:
    objects = document.get("objects")
    if not isinstance(objects, list):
        raise RuleLoadError("STIX bundle objects must be an array")
    if len(objects) > MAX_RULES:
        raise RuleLoadError(f"too many STIX objects; limit is {MAX_RULES}")
    rules: list[Rule] = []
    for obj in objects:
        if not isinstance(obj, Mapping) or obj.get("type") != "indicator":
            continue
        if obj.get("revoked") is True:
            continue
        pattern = obj.get("pattern")
        if not isinstance(pattern, str):
            raise RuleLoadError(f"STIX indicator has no string pattern: {obj.get('id', 'indicator')}")
        if len(pattern) > 8192:
            raise RuleLoadError(f"STIX pattern is too long in {obj.get('id', 'indicator')}")
        if str(obj.get("pattern_type", "stix")).lower() != "stix":
            raise RuleLoadError(f"unsupported STIX pattern_type in {obj.get('id', 'indicator')}")
        atoms = list(_STIX_ATOM.finditer(pattern))
        # MVT documents a single-value STIX subset.  Reject compound patterns
        # instead of silently claiming that every boolean expression was
        # evaluated correctly.
        if len(atoms) > 1:
            raise RuleLoadError(f"unsupported compound STIX pattern in {obj.get('id', 'indicator')}")
        stripped = pattern.strip()
        if len(atoms) != 1 or not (stripped.startswith("[") and stripped.endswith("]")):
            raise RuleLoadError(f"unsupported STIX pattern in {obj.get('id', 'indicator')}")
        if atoms[0].group(0) != stripped[1:-1].strip():
            raise RuleLoadError(f"unsupported STIX expression in {obj.get('id', 'indicator')}")
        for index, atom in enumerate(atoms):
            indicator_type = _stix_type(atom.group("object"), atom.group("property"))
            if indicator_type is None:
                raise RuleLoadError(f"unsupported STIX observable in {obj.get('id', 'indicator')}")
            raw_value = re.sub(r"\\(['\"\\])", r"\1", atom.group("value"))
            value = normalise_indicator(indicator_type, raw_value)
            base_id = str(obj.get("id", "stix-indicator"))
            raw_labels = obj.get("labels", [])
            if not isinstance(raw_labels, list):
                raise RuleLoadError(f"STIX labels must be an array in {obj.get('id', 'indicator')}")
            labels = [str(label).lower() for label in raw_labels if isinstance(label, str)]
            severity = next((item for item in ("critical", "high", "medium", "low", "info") if item in labels), "high")
            external_references = _external_references(obj.get("external_references", []))
            public_source = next(
                (
                    str(reference["url"])
                    for reference in external_references
                    if "url" in reference
                ),
                source,
            )
            rules.append(
                Rule(
                    id=f"{base_id}:{index + 1}" if len(atoms) > 1 else base_id,
                    name=str(obj.get("name", base_id)),
                    indicator_type=indicator_type,
                    value=value,
                    match=_default_match(indicator_type),
                    severity=Severity(severity),
                    confidence=_bounded_int(obj.get("confidence", 80)),
                    description=str(obj.get("description", "")),
                    source=_source_name(public_source),
                    tags=tuple(labels),
                    metadata={
                        "stix_pattern_type": str(obj.get("pattern_type", "stix")),
                        "valid_from": str(obj.get("valid_from", ""))[:100],
                        "valid_until": str(obj.get("valid_until", ""))[:100],
                        "external_references": external_references,
                        "provenance_complete": any(
                            "url" in reference for reference in external_references
                        ),
                    },
                )
            )
    if not rules:
        raise RuleLoadError("STIX bundle contains no supported indicator patterns")
    return rules, {"format": "stix2", "id": str(document.get("id", ""))}


def _stix_type(object_name: str, property_name: str) -> IndicatorType | None:
    obj = object_name.lower().replace("_", "-")
    prop = property_name.lower().replace("\"", "").replace("'", "")
    if obj == "domain-name" and prop.endswith("value"):
        return IndicatorType.DOMAIN
    if obj == "url" and prop.endswith("value"):
        return IndicatorType.URL
    if obj == "file" and prop.endswith("name"):
        return IndicatorType.FILE_NAME
    if obj == "file" and prop.endswith("path"):
        return IndicatorType.FILE_PATH
    if obj == "file" and "hashes" in prop:
        if "sha-256" in prop or "sha256" in prop:
            return IndicatorType.HASH_SHA256
        if "sha-1" in prop or "sha1" in prop:
            return IndicatorType.HASH_SHA1
        if "md5" in prop:
            return IndicatorType.HASH_MD5
    if obj == "process" and (prop.endswith("name") or "command-line" in prop or "command_line" in prop):
        return IndicatorType.PROCESS
    if ("profile" in obj) and any(part in prop for part in ("identifier", "payloadidentifier", "id")):
        return IndicatorType.CONFIG_PROFILE_ID
    if any(part in obj for part in ("app", "application", "software", "bundle")) and any(
        part in prop for part in ("bundle", "identifier", "id", "name")
    ):
        return IndicatorType.APP_ID
    return None


def _default_match(indicator_type: IndicatorType) -> MatchMode:
    return MatchMode.SUBDOMAIN if indicator_type is IndicatorType.DOMAIN else MatchMode.EXACT


def _match_allowed(indicator_type: IndicatorType, match: MatchMode) -> bool:
    if indicator_type in {
        IndicatorType.HASH_MD5,
        IndicatorType.HASH_SHA1,
        IndicatorType.HASH_SHA256,
    }:
        return match is MatchMode.EXACT
    if indicator_type is IndicatorType.DOMAIN:
        return match in {MatchMode.EXACT, MatchMode.SUBDOMAIN}
    if indicator_type is IndicatorType.URL:
        return match in {MatchMode.EXACT, MatchMode.CONTAINS, MatchMode.PREFIX}
    return match in {MatchMode.EXACT, MatchMode.CONTAINS, MatchMode.PREFIX, MatchMode.GLOB}


def _external_references(raw: Any) -> list[dict[str, str]]:
    if raw in (None, []):
        return []
    if not isinstance(raw, list):
        raise RuleLoadError("STIX external_references must be an array")
    if len(raw) > 20:
        raise RuleLoadError("STIX external_references exceeds the limit of 20")
    references: list[dict[str, str]] = []
    for item in raw[:20]:
        if not isinstance(item, Mapping):
            raise RuleLoadError("STIX external reference must be an object")
        reference: dict[str, str] = {}
        for key, maximum in (("source_name", 256), ("external_id", 256)):
            value = str(item.get(key, "")).strip()
            if value:
                if key == "source_name":
                    reference[key] = _source_name(value)[:maximum]
                else:
                    reference[key] = "".join(
                        character
                        for character in value
                        if unicodedata.category(character) not in {"Cc", "Cf"}
                    )[:maximum]
        url = str(item.get("url", "")).strip()
        if url:
            safe_url = _source_name(url)
            if not safe_url.lower().startswith(("https://", "http://")):
                raise RuleLoadError("STIX external reference URL must use HTTP(S)")
            reference["url"] = safe_url[:1000]
        if reference:
            references.append(reference)
    return references


def _metadata_text(raw: Any, maximum: int) -> str:
    value = str(raw).strip()
    if len(value) > maximum:
        raise RuleLoadError(f"rule-pack metadata exceeds {maximum} characters")
    return value


def _hash_type(value: str) -> IndicatorType:
    try:
        return {
            32: IndicatorType.HASH_MD5,
            40: IndicatorType.HASH_SHA1,
            64: IndicatorType.HASH_SHA256,
        }[len(value)]
    except KeyError as exc:
        raise RuleLoadError("generic hash values must contain 32, 40 or 64 hexadecimal characters") from exc


def _enum(enum_type, raw: Any, label: str):  # type: ignore[no-untyped-def]
    if isinstance(raw, enum_type):
        return raw
    try:
        return enum_type(str(raw).lower())
    except ValueError as exc:
        raise RuleLoadError(f"unsupported {label}: {raw!r}") from exc


def _bounded_int(raw: Any) -> int:
    if isinstance(raw, bool):
        raise RuleLoadError("confidence must be an integer from 0 to 100")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise RuleLoadError(f"invalid confidence: {raw!r}") from exc
    if isinstance(raw, float) and not raw.is_integer():
        raise RuleLoadError("confidence must be an integer from 0 to 100")
    if isinstance(raw, str) and str(value) != raw.strip():
        raise RuleLoadError("confidence must be an integer from 0 to 100")
    if not 0 <= value <= 100:
        raise RuleLoadError("confidence must be between 0 and 100")
    return value


def _source_name(raw: Any) -> str:
    if isinstance(raw, Mapping):
        raw = raw.get("url", raw.get("name", "local-rule"))
    value = "".join(
        character
        for character in str(raw).strip()
        if unicodedata.category(character) not in {"Cc", "Cf"}
    )
    if not value:
        return "local-rule"
    if value.lower().startswith(("https://", "http://")):
        parts = urlsplit(value)
        if not parts.hostname or parts.username is not None or parts.password is not None:
            raise RuleLoadError("rule source URL must not contain credentials and must have a host")
        try:
            host = parts.hostname.encode("idna").decode("ascii").lower()
            port_number = parts.port
        except (UnicodeError, ValueError) as exc:
            raise RuleLoadError("rule source URL is invalid") from exc
        port = f":{port_number}" if port_number else ""
        rendered_host = f"[{host}]" if ":" in host else host
        # Queries/fragments frequently carry access tokens and are unnecessary
        # for stable public provenance in a shareable report.
        return urlunsplit(
            (parts.scheme.lower(), f"{rendered_host}{port}", parts.path or "/", "", "")
        )[:2048]
    normalized = value.replace("\\", "/")
    suffix = PurePosixPath(normalized).suffix.lower() if "/" in normalized else ""
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
        suffix = ""
    token = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"local-source{suffix} · ref {token}"


def _is_public_source(raw: Any) -> bool:
    try:
        return _source_name(raw).lower().startswith(("https://", "http://"))
    except RuleLoadError:
        return False


def _first_pack_source(pack: Mapping[str, Any]) -> Any:
    sources = pack.get("sources", [])
    if not isinstance(sources, list):
        return ""
    return next((item for item in sources[:20] if _is_public_source(item)), "")


def _safe_pack_metadata(pack: Mapping[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, maximum in (
        ("id", 256),
        ("version", 100),
        ("license", 256),
        ("created_at", 100),
        ("description", 1000),
    ):
        value = _metadata_text(pack.get(key, ""), maximum)
        if value:
            safe[key] = value
    sources = pack.get("sources", [])
    if isinstance(sources, list):
        public_sources = [
            _source_name(item)
            for item in sources[:20]
            if _is_public_source(item)
        ]
        if public_sources:
            safe["sources"] = public_sources
    return safe


def _read_rule_text(path: Path) -> tuple[str, int]:
    """Read one stable regular rule file through a bounded descriptor."""

    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise RuleLoadError(f"rule input is not a regular file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        after = os.fstat(descriptor)
        if not stat.S_ISREG(after.st_mode) or (
            before.st_dev,
            before.st_ino,
        ) != (after.st_dev, after.st_ino):
            raise RuleLoadError(f"rule file changed while being opened: {path.name}")
        if after.st_size > MAX_RULE_FILE_BYTES:
            raise RuleLoadError(f"rule file exceeds 10 MiB: {path.name}")
        chunks: list[bytes] = []
        remaining = MAX_RULE_FILE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        if len(payload) > MAX_RULE_FILE_BYTES:
            raise RuleLoadError(f"rule file grew beyond 10 MiB: {path.name}")
        return payload.decode("utf-8"), len(payload)
    finally:
        os.close(descriptor)
