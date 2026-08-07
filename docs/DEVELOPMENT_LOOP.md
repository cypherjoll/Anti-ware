# Evidence-driven development loop

This loop keeps changes small, testable, privacy-preserving, and defensive. One iteration implements one observable behavior.

## Before an iteration

1. Read `README.md`, `docs/THREAT_MODEL.md`, `SECURITY.md`, the relevant code, and existing tests.
2. Inspect `git status` and preserve unrelated user changes.
3. State one behavior, its evidence source, affected trust boundary, and acceptance test. Prefer primary Apple or MVT documentation for format/security claims.
4. Stop if the request requires real personal evidence, offensive capability, destructive remediation, a new runtime dependency without approval, or an unsupported factual claim.

## Red–green–review cycle

1. **Red:** add or adjust a minimal synthetic fixture and a failing `unittest`. Never use a real backup, message, contact, account, device identifier, MVT case output, or live IOC. Network examples use reserved `.test` domains.
2. **Green:** implement the smallest deterministic change. Evidence is opened read-only; parsers are bounded; errors become explicit coverage records; no artifact is executed.
3. **Targeted test:** run the changed test module until it passes.
4. **Full gates:** run the platform quality script and review every failure, skip, warning, and changed report fixture.
5. **Security review:** check containment, symlink/archive handling, parser limits, SQLite read-only behavior, HTML escaping/CSP, redaction, stable ordering, and lack of network calls.
6. **Language review:** confirm the UI never says “clean,” “safe,” or “not infected.” Findings explain evidence and provenance; remediation distinguishes preservation from state-changing action.
7. **Diff review:** inspect the complete diff, ensure only intended files changed, and document commands and results. Do not weaken a test merely to make it pass.

## Fixture policy

Fixture builders should create temporary backup manifests, SQLite databases, plists, MVT-like JSON, STIX2 bundles, logs, and ZIPs during tests. Use deterministic timestamps, fake record IDs, generic prose, and `.test` network indicators. Test at least:

- valid and malformed input for every adapter;
- encrypted-backup detection;
- ZIP traversal, symlink, compression-ratio, member-count, and size rejection;
- exact normalization and boundary behavior for every indicator type;
- unsupported STIX2 expressions reported as unsupported, never silently checked;
- duplicate suppression and independent-evidence correlation;
- deterministic JSON ordering and standalone escaped HTML;
- default PII minimization and report path containment;
- partial scans and limit hits shown in coverage;
- exit codes `0` completed, `2` invalid input/rules, and `1` unexpected internal error;
- a test that blocks accidental network access.

## Quality gates

Run one bounded pass after every meaningful change:

```console
bash scripts/quality-loop.sh
```

or on Windows:

```console
powershell -ExecutionPolicy Bypass -File scripts/quality-loop.ps1
```

The pass compiles source/tests, runs all standard-library unit tests, validates the synthetic rule pack, checks CLI help, and runs `git diff --check`. CI repeats the same core gates on supported Python versions and operating systems.

## Stop conditions

Stop and report the precise blocker when:

- expected behavior cannot be supported by a primary source or a synthetic reproduction;
- a change would expose, upload, rewrite, delete, or remediate evidence;
- a fixture contains plausible personal or incident data;
- a parser cannot be bounded or an archive path cannot be proven contained;
- tests regress outside the selected slice and the cause is not understood;
- the requested feature develops or operationalizes exploitation, delivery, persistence, evasion, or surveillance;
- credentials, live IOC feeds, external coordination, additional permissions, or a new dependency are required;
- JSON/report compatibility must be broken without an approved versioning plan.

Do not mark the iteration complete because time or context is low. Completion requires a passing synthetic test, full gates, reviewed diff, and a concise evidence log.

## Iteration record

Use this compact PR/task note:

```text
Behavior:
Evidence/source:
Threat boundary:
Synthetic test added:
Commands run and results:
Coverage/privacy impact:
Known limits and follow-up:
```
