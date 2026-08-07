# Contributing

Contributions are welcome when they keep Antiware defensive, offline, explainable, and privacy-first.

## Set up

Use Python 3.11 or newer:

```console
python -m pip install -e .
python -m unittest discover -s tests -v
python -m antiware_ios validate-rules rules/example-rules.json
```

Run `scripts/quality-loop.ps1` on Windows or `scripts/quality-loop.sh` on macOS/Linux before opening a pull request.

## Change process

1. Open or reference an issue describing one observable behavior and its evidence source.
2. Add a builder-generated synthetic fixture and a failing `unittest`.
3. Make the smallest standard-library implementation change.
4. Run targeted and full quality gates, then review the entire diff.
5. Update English and Italian user documentation when the public workflow changes.

PRs must state behavior, primary source, trust boundary, tests run/results, privacy/coverage impact, and known limits. Preserve stable JSON fields or version the schema and document migration. Keep console, JSON, and dashboard claims consistent.

## Data and IOC policy

Never commit real backups, MVT outputs, logs, reports, messages, contacts, browsing data, Apple Account details, device IDs, credentials, or incident data. Test values must be obviously synthetic; network values must use reserved `.test` domains.

`rules/example-rules.json` will never contain live IOCs. Proposals for a separate real rule pack require public primary-source provenance, collection/publication dates, confidence and severity rationale, license/redistribution permission, expiry/review policy, and tests that do not embed personal data. Broad or unattributable indicators will not be accepted.

## Defensive boundary

Do not contribute exploit code, weaponization, payload delivery, persistence, credential collection, evasion, surveillance, automatic remediation, telemetry, or evidence upload. Parser changes must be bounded, read-only, deterministic, and covered for malformed inputs, path containment, resource exhaustion, redaction, and HTML escaping.

Finding language must not state that a device is clean, safe, infected, or attributed to an actor solely from one IOC. Posture observations remain separate from indicator findings. Remediation explains preservation and state-changing tradeoffs and never runs automatically.

## Pull-request checklist

- [ ] Only intended files changed; unrelated work is preserved.
- [ ] A synthetic failing-then-passing test demonstrates the behavior.
- [ ] Full quality gates pass on a supported Python version.
- [ ] No personal, secret, live-incident, or real-IOC data is present.
- [ ] Input bounds and partial coverage are explicit.
- [ ] JSON/HTML are deterministic, minimized, escaped, and offline.
- [ ] Documentation and threat model are updated where needed.
- [ ] The final wording never promises a clean bill of health.

Be respectful, precise, and willing to separate a large proposal into reviewable slices. Security issues follow [`SECURITY.md`](SECURITY.md), not the public issue tracker.
