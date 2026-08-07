# Threat model

## Purpose and security claim

Antiware iOS Triage performs offline, read-only triage of supplied iOS artifacts. Its useful claim is limited to: “these observations were extracted from this input, under these limits, and matched these versioned rules.” It does **not** claim to establish that a device is clean, uncompromised, or safe.

The tool is designed for defenders, researchers, journalists, civil-society responders, and device owners. It must not add exploit development, payload delivery, persistence, credential collection, evasion, or offensive surveillance features.

## Assets to protect

- original backups, exports, and their filesystem metadata;
- message, contact, browsing, location, account, device, and organization data contained in evidence;
- rule-pack integrity and provenance;
- report correctness, reproducibility, and chain-of-custody notes;
- the workstation running the scanner.

## Trust boundaries

Evidence, archives, manifests, plists, JSON, SQLite databases, text, MVT output, STIX2 objects, and native rules are untrusted input. Python and its standard library, the local operating system, and the checked-out Antiware code are in the trusted computing base. A compromised host or Python runtime is out of scope.

No network service is trusted or required during a scan. The scanner has no telemetry and performs no automatic IOC downloads, reputation lookups, browser requests, account login, device management, or cloud upload.

## Data flow

1. Detect the input type without executing content.
2. For ZIP input, preflight the classic central directory, reject unsupported
   layouts, validate every member, and read accepted members into bounded
   memory without extracting the archive to the evidence tree.
3. Enumerate artifacts deterministically without following symbolic links or reparse points outside the input root.
4. Extract bounded observations with format-specific adapters.
5. Normalize and compare observations with validated native rules and supported single-value STIX2 indicators.
6. Deduplicate findings and retain rule/input provenance and coverage warnings.
7. Through the CLI, write user-requested JSON and standalone HTML outside the evidence tree.

The report should contain normalized matched values and minimal source references, not unrelated source content. Absolute user paths, contact values, message bodies, browsing titles, and device identifiers are redacted or pseudonymized by default.

## Expected attacks and required controls

| Threat | Required control |
| --- | --- |
| ZIP path traversal or absolute paths | Reject empty, absolute, drive-qualified, and `..` member paths and skip archive links. Members are never extracted to the filesystem. |
| ZIP bomb, deep nesting, or resource exhaustion | Preflight archive and metadata sizes; reject ZIP64/multi-disk input and nested expansion; bound member count, per-file bytes, total expanded bytes, compression ratio, parsed records, text length, and scan operations; report truncation. |
| Symlink, junction, or manifest path escape | Do not follow links; validate file identifiers and path components; confirm containment; open regular files with identity checks. Concurrent mutation of the evidence tree remains a documented residual risk. |
| Malformed plist/JSON/STIX2/SQLite | Bound input before parsing, catch parser errors per artifact, continue only when safe, and surface incomplete coverage. Arbitrary SQLite artifacts are not queried in v0.1. |
| SQLite side effects or extension loading | Only iOS `Manifest.db` is queried, through an immutable read-only URI and fixed schema/query. Other databases receive bounded byte/string matching; no extensions or attacker-selected SQL are loaded. |
| Rule-based denial of service | Bounded and validated native/STIX forms, size/count limits, type-specific match modes, no user-supplied regular expressions, and bounded string matching. |
| HTML/script injection | Escape every evidence/rule field, use no remote assets or active JavaScript, and include a restrictive Content Security Policy. |
| Evidence modification | Read-only opens; never write under the input root; outputs are explicit; do not quarantine, delete, repair, reset, or update. |
| Secret leakage | No credentials in flags or logs; no raw content by default; JSON errors omit evidence snippets; documentation and tests use synthetic data only. |
| Silent parser or adapter failure | Record sanitized warnings, limits, skips, artifact counts, analysis status, and coverage completeness. Missing data must never become a pass. |
| Stale or untrustworthy IOC | Preserve the ruleset SHA-256 and available pack ID, version, source, license, and validity metadata; distinguish indicator severity, rule-declared confidence, and provenance completeness. |
| Nondeterministic conclusions | Stable ordering, explicit tool version, applied limits, and combined ruleset SHA-256; scan IDs and timestamps intentionally vary. |

ZIP members are not extracted. The only staged evidence in v0.1 is a bounded
copy of `Manifest.db`, placed in a system temporary file so SQLite can query a
stable read-only snapshot; it is removed on normal completion, but forced
termination can leave it for manual cleanup. The CLI prevents reports from
being written inside the evidence tree and report writers do not overwrite an
existing file without an explicit flag.

## Detection and scoring semantics

An exact match is an observation, not attribution. Each finding exposes its
rule ID/name, indicator type and normalized value, severity and confidence,
pseudonymized artifact reference, evidence kind, available rule source
metadata, and a plain-language explanation. The report envelope carries the
combined ruleset hash, applied limits, artifact counters, coverage state, and
bounded warnings; the dashboard derives proportionate next-step guidance.

If a priority score is shown, it is a deterministic triage-ordering aid, not a probability of infection. Repetition from one artifact must not masquerade as independent corroboration. A posture observation such as a configuration profile, enterprise app, or jailbreak marker is contextual and must not be labeled malware without an indicator or independent evidence.

The only acceptable zero-match wording is equivalent to: **“No known indicators were detected in the analyzed artifacts.”** It is valid only when IOC rules were loaded and usable artifacts were evaluated, and it must be adjacent to coverage and limitation information. Ruleless posture-only and incomplete scans use distinct states.

## Inherent limitations

The scanner cannot inspect live memory, kernel state, radio/baseband firmware, Secure Enclave data, server-side Apple information, encrypted traffic, or data omitted from the backup/export. Encrypted backups must first be decrypted by another trusted workflow. A sophisticated implant can avoid persistent artifacts, remove traces, manipulate timestamps, use infrastructure absent from public rules, or exploit a source the backup does not contain.

False positives and false negatives are expected. A high-confidence match requires human verification; no match is never a clean bill of health. An Apple threat notification is a separate high-confidence signal and should be treated seriously even if this scanner reports no matches.

Filesystem containment is best-effort against a concurrently hostile local
process. A process that can replace directories, junctions, or output parents
while a scan is running may race path checks on platforms without a portable
handle-relative traversal API. Scan an offline, access-controlled evidence copy
on a trusted workstation; do not treat the scanner as a sandbox for an active
local adversary.

## Safe remediation boundary

Antiware only recommends actions. It never performs device or account changes. Guidance must separate:

- **preserve first:** retain original evidence, hashes, scan configuration, and reports;
- **verify:** check rule provenance and seek independent corroboration;
- **protect:** use a separate trusted device when appropriate, update Apple software, and consider Lockdown Mode for highly targeted people;
- **escalate:** verify Apple notifications directly at `account.apple.com` and contact a qualified rapid-response or forensic provider.

Removing a profile, resetting a device, rotating credentials, or updating software can alter evidence. Personal safety may justify immediate action; the tool must state the tradeoff rather than choose for the user.

## Primary references

- Apple Platform Security: [App security overview](https://support.apple.com/guide/security/app-security-overview-sec35dd877d0/web)
- Apple Support: [Threat notifications and mercenary spyware](https://support.apple.com/en-us/102174)
- Apple Support: [Lockdown Mode](https://support.apple.com/en-us/105120)
- MVT: [documentation](https://docs.mvt.re/en/stable/), [backup checking](https://docs.mvt.re/en/latest/ios/backup/check/), and [IOC/STIX2 support](https://docs.mvt.re/en/stable/iocs/)

Review this threat model whenever a new input format, parser, report field, network feature, dependency, or remediation action is proposed.
