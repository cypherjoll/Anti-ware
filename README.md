# Antiware iOS Triage

Antiware iOS Triage is an open-source, offline tool for evidence-driven triage of iPhone and iPad artifacts. It examines local backups, already-decrypted backups, Mobile Verification Toolkit (MVT) JSON outputs, log exports, and ZIP containers; correlates observations with local rules or the MVT-compatible subset of STIX2; and produces an explainable JSON report and a self-contained local HTML dashboard.

> **Important:** this project cannot prove that a device is clean or safe. “No known indicators were detected in the analyzed artifacts” means only that the supplied rules did not match the artifacts that were available to the scan.

The workflow is independently designed around guided mobile-security triage: prepare evidence, check coverage, analyze, understand every finding, and choose a proportionate next action. It is not affiliated with, and does not copy the branding or interface of, any commercial mobile-security product.

## What it is for

iOS security architecture makes classic self-replicating viruses uncommon, but targeted spyware, malicious profiles, unsafe distribution channels, and exploit chains remain meaningful risks. A desktop scanner cannot inspect the live iOS kernel or every protected data source. Antiware therefore focuses on a narrower, useful job:

- preserve and inspect exported artifacts without executing them;
- match domains, URLs, file hashes, paths, bundle identifiers, and other supported values against attributable rules;
- ingest MVT outputs and the single-value STIX2 patterns documented by MVT;
- separate **indicator findings** from lower-confidence **posture observations**;
- show exactly why a record matched, what was and was not examined, and what to do next;
- keep evidence and reports on the local machine, with no telemetry or automatic uploads.

This is a defensive triage tool, not an exploit framework, endpoint protection agent, live device monitor, or replacement for a qualified forensic examination.

## Supported inputs

The v0.x input contract is intentionally file based:

- Finder/iTunes-style iOS backup directories that are unencrypted or already decrypted;
- directories containing MVT JSON results;
- log, plist, JSON, text, CSV, and SQLite artifacts (bounded byte/string matching only, except for the fixed read-only `Manifest.db` adapter);
- bounded members of classic ZIP archives, scanned individually. Reconstructing
  an iOS backup through `Manifest.db` requires an extracted backup directory;
  ZIP64, multi-disk and nested expansion are unsupported, while encrypted
  members are skipped with a coverage warning.

Encrypted backups are detected but are not decrypted by this project. Decrypt them using a trusted, documented workflow before scanning. Do not provide a backup password on a command line or commit it to this repository.

Treat every input as untrusted. The scanner refuses unsafe ZIP containers,
skips unsafe members and links, and reports resource-limit skips. Nested
archives are not expanded. It never intentionally writes into the evidence
directory.

## Quick start

Requires Python 3.11 or newer and has no third-party runtime dependencies.

```console
python -m pip install -e .
antiware-ios --help
antiware-ios validate-rules rules/example-rules.json
antiware-ios scan /path/to/evidence --rules rules/example-rules.json --json ./reports/scan.json --html ./reports/dashboard.html
```

`--rules` may be supplied more than once to combine local native rule packs and supported STIX2 files. Inputs, rule packs, and output paths remain local. The example pack uses only reserved `.test` domains and is intended to demonstrate behavior, not detect real campaigns.

An IOC scan requires at least one `--rules` file. Use `--posture-only` only
when you intentionally want configuration/posture observations without IOC
correlation; that mode is labelled separately and is never presented as a
zero-match IOC result.

The command contract is deliberately automation friendly:

- a human-readable summary is printed when the scan completes;
- `--json PATH` writes a versioned machine-readable report;
- `--html PATH` writes one standalone HTML file with no remote assets, scripts, or network calls;
- `--include-paths` opts into forensic paths that may contain personal data;
  without it, target and evidence references are opaque;
- existing report files are preserved unless `--force` is supplied explicitly, and reports cannot be written inside the evidence directory;
- exit code `0` means the scan completed, including when findings exist;
- exit code `2` means the input, rules, or requested scan were invalid;
- exit code `1` is reserved for an unexpected internal failure.

Findings are data, not process failures. CI systems should evaluate the report fields rather than treating any finding as a crashed scan.

## Guided workflow

### 1. Prepare without destroying evidence

Work from a copy. Keep the original backup or export unchanged, record how it was obtained, and store it on an encrypted volume with access limited to the people handling the case. Avoid renaming or deleting files inside a backup. A reset, profile removal, account change, or software update can alter forensic evidence; when personal safety permits, coordinate evidence preservation with a qualified responder first.

### 2. Validate coverage

Run `validate-rules` before analysis. After the scan, review the detected input
type, artifact counts, skips, parser warnings, available pack IDs, combined
ruleset hash, and applied safety limits. Missing data is a limitation, never an
implicit pass.

### 3. Analyze offline

The scanner creates normalized observations from manifest metadata and supported artifacts, then performs deterministic matching. It does not execute files, load SQLite extensions, call external reputation services, or download indicator updates. Results can therefore be reproduced with the same evidence, tool version, applied limits, and combined ruleset hash.

### 4. Understand the evidence

The local dashboard is a review surface, not a verdict screen. It contains:

- **Scope and coverage:** analysis status, coverage completeness, detected input, artifacts examined, enforced limits, skips, and non-fatal warnings;
- **Posture:** security-relevant observations that are not automatically evidence of spyware;
- **Findings:** severity, confidence, indicator type, normalized match, evidence reference, matching rationale, and available rule provenance;
- **Next steps:** deduplicated preservation, verification, escalation, and posture guidance;
- **Limitations:** unavailable sources and conclusions the scan cannot support.

Raw message bodies, contact details, browsing titles, and absolute user paths are omitted from reports by default. Evidence references are minimized or pseudonymized. Reports still contain sensitive security metadata and must be protected like the source evidence.

### 5. Act proportionately

Use the finding explanation and confidence, not color alone:

1. **Informational/posture observation:** confirm context. A managed profile or enterprise app may be legitimate. Ask the device owner or organization before changing it.
2. **Review finding:** preserve the report and source artifact, verify rule provenance, and look for independent corroboration.
3. **High-confidence indicator or Apple threat notification:** take it seriously. From a separate trusted device if appropriate, verify any Apple notification by signing in directly to `account.apple.com`, preserve evidence, and seek qualified incident-response assistance. Do not click links in a purported notification.
4. **Exposure reduction:** install current Apple software and consider Lockdown Mode when the person may be individually targeted. These steps can change device state; preservation and immediate personal safety determine the order.

The tool never deletes, quarantines, resets, updates, or changes an iOS device automatically.

## Rule inputs

Native JSON v1 and compatibility forms accepted for interoperability are
bounded and validated. The canonical authored format is demonstrated by the
example pack.
Authored packs should provide stable IDs, types, values, match modes, severity,
confidence, family/tags, and primary-source references; compatibility defaults
do not substitute for provenance. Regex supplied by rule packs is not
supported in v1. See [`rules/example-rules.json`](rules/example-rules.json) for
a non-live example.

MVT uses STIX2 indicator files for supported single-value patterns. Antiware ignores non-indicator bundle objects and rejects unsupported or compound indicator expressions rather than silently treating them as evaluated.

Domain names and URL scheme/host components are canonicalized; URL path and
query components retain case. Consequently, exact, prefix, and contains URL
rules are case-sensitive after scheme/host normalization.

Rule provenance is part of the evidence. A public indicator can be stale,
reassigned, overly broad, or incorrectly transcribed. Reports retain the
combined ruleset hash, available pack ID/version metadata, each matched rule's
source reference, and an aggregate warning for rules without validated public
provenance. A pack that omits provenance remains visibly incomplete and must
not be treated as authoritative.

## Development and verification

```console
python -m compileall -q src/antiware_ios tests
python -m unittest discover -s tests -v
python -m antiware_ios validate-rules rules/example-rules.json
```

On Windows, run `powershell -ExecutionPolicy Bypass -File scripts/quality-loop.ps1`. On macOS or Linux, run `bash scripts/quality-loop.sh`. The bounded maintainer process is documented in [`docs/DEVELOPMENT_LOOP.md`](docs/DEVELOPMENT_LOOP.md); the reusable coding-agent prompt is in [`prompts/MAINTAINER_AGENT.md`](prompts/MAINTAINER_AGENT.md).

The measurable path from one-shot triage to baselining, trusted rule supply, guided acquisition, and evaluated mobile threat hunting is in [`docs/ROADMAP.md`](docs/ROADMAP.md).

Only synthetic fixtures belong in the repository. Never open an issue or pull request containing a real backup, MVT output, log export, report, phone number, Apple Account detail, device identifier, or live incident data. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md) before contributing.

## Security model and limitations

Read [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the full boundary. Important limits include:

- backup and export contents are incomplete views of a device;
- sophisticated spyware may leave no available artifact, remove traces, or use an indicator absent from the selected packs;
- the scanner cannot inspect live memory, kernel state, radio firmware, Secure Enclave contents, encrypted network traffic, or Apple-internal threat intelligence;
- timestamps may be missing, transformed, or manipulated;
- posture checks are contextual and can generate false positives;
- IOC matches can be false positives, while no match can be a false negative.

Never describe a completed scan as a “clean bill of health.”

## Primary references

- Apple Platform Security, [App security overview](https://support.apple.com/guide/security/app-security-overview-sec35dd877d0/web) — code signing, distribution, sandboxing, and platform controls.
- Apple Support, [About Apple threat notifications and protecting against mercenary spyware](https://support.apple.com/en-us/102174) — notification verification and escalation guidance.
- Apple Support, [About Lockdown Mode](https://support.apple.com/en-us/105120) — purpose, tradeoffs, and activation steps.
- Mobile Verification Toolkit, [documentation](https://docs.mvt.re/en/stable/) and [Indicators of Compromise](https://docs.mvt.re/en/stable/iocs/) — backup analysis workflow and MVT’s supported STIX2 subset.

These links are authoritative context, not an endorsement of this project. Antiware iOS Triage is not affiliated with Apple or the MVT maintainers.

## License

MIT. See [`LICENSE`](LICENSE).
