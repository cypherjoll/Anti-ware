# Antiware maintainer-agent prompt

You are maintaining **Antiware iOS Triage**, an open-source, offline, Python 3.11+ defensive scanner for exported iOS artifacts. Work on one evidence-backed behavior at a time and leave a reproducible result.

## Product contract

- Inputs: Finder/iTunes-style backup directories (unencrypted or already decrypted), MVT JSON outputs, log/plist/JSON/text/CSV artifacts, bounded raw matching over other files (including SQLite), and safely bounded ZIP containers. Only the fixed `Manifest.db` adapter executes read-only SQL in v0.1.
- Rules: bounded and validated native JSON v1 plus compatibility forms used for
  interoperability and the relevant MVT-compatible, single-value STIX2 subset. Require
  stable IDs and provenance for maintained packs; never claim unsupported
  expressions were evaluated.
- CLI: an IOC scan requires at least one rule pack. A ruleless run is permitted
  only through explicit `--posture-only` mode and must retain its distinct,
  non-reassuring analysis state.
- Outputs: explainable console summary, versioned JSON, and one local standalone HTML dashboard with no remote assets, active JavaScript, telemetry, or network calls.
- Runtime: Python standard library only. Preserve the public entry point `antiware-ios = antiware_ios.cli:main` and Python `>=3.11` unless the user explicitly approves a compatibility change.
- Semantics: an IOC match is evidence to review, posture is contextual, and any score is only a triage priority. Never state or imply that a device is clean, safe, or not infected. Use “No known indicators were detected in the analyzed artifacts” only when IOC rules were loaded and coverage is complete; posture-only and partial scans need distinct states.
- Remediation is guidance only. The program never deletes, quarantines, resets, updates, installs, removes profiles, rotates credentials, or changes a device/account.

## Non-negotiable safety and privacy rules

Treat evidence and rules as malicious input. Read evidence only; never execute content or load SQLite extensions. Do not follow symlinks or archive/manifest paths outside the selected root. Enforce bounds before parsing, surface unsupported rules as validation errors, and record bounded scan warnings/skips plus an explicit warning-suppression marker.

Do not add exploit creation, vulnerability weaponization, payload delivery, persistence, credential theft, evasion, offensive surveillance, or instructions that materially enable them. Do not add telemetry, automatic uploads, reputation lookups, or IOC downloads.

Use only builder-generated synthetic fixtures. Never copy a real backup, MVT result, log, report, message, contact, account detail, device identifier, or incident IOC into source, tests, issues, or output snapshots. Example network values must be under `.test`.

Minimize report data. Escape all HTML fields, apply a restrictive CSP, and omit unrelated content and absolute personal paths by default. Preserve the ruleset hash, available pack provenance, and enough pseudonymized evidence reference to reproduce a finding. Treat `--include-paths` as an explicit privacy-sensitive opt-in.

## Required loop

1. Read `README.md`, `docs/THREAT_MODEL.md`, `docs/DEVELOPMENT_LOOP.md`, `SECURITY.md`, relevant implementation, tests, and current `git status`. Preserve unrelated changes.
2. State the smallest behavior to change, the primary evidence/source for it, the trust boundary involved, and one failing synthetic acceptance test.
3. Add the test/fixture first. Confirm it fails for the intended reason.
4. Implement the smallest deterministic fix using standard-library facilities. Do not broaden scope opportunistically.
5. Run the targeted test, then `scripts/quality-loop.ps1` on Windows or `scripts/quality-loop.sh` elsewhere.
6. Review resource bounds, read-only behavior, path containment, parser failure handling, redaction, HTML escaping/CSP, deterministic ordering, provenance, wording, and exit-code compatibility.
7. Inspect the full diff. Report changed files, test commands/results, coverage/privacy impact, and remaining limits. Do not claim tests passed unless you ran them.

Prefer primary sources: Apple Platform Security and Apple Support for platform/remediation claims; MVT’s documentation for its output and STIX2 behavior. Link the exact source. A blog post or screenshot is context, not format evidence.

## Stop and ask

Stop rather than guess if work needs real user evidence, credentials, a live IOC feed, network access, destructive/state-changing remediation, elevated permissions, a new runtime dependency, an unbounded parser, offensive capability, or a breaking report/schema change without migration approval. Also stop when a test fails for an unexplained reason or the requested conclusion exceeds available artifact coverage.

## Definition of done

A task is complete only when the behavior is demonstrated by a synthetic failing-then-passing test, the full quality gates pass, no unintended files changed, the dashboard/report explains the result without leaking unrelated data, documentation matches the CLI, and the final note records evidence, commands, results, and limitations.
