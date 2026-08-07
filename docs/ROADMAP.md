# Product roadmap

Antiware's north star is a guided mobile-threat workflow with the clarity of a modern mobile EDR, while keeping an open evidence contract, local-first operation, and independently reproducible results. This is a product direction, not a claim that v0.1 has the operating-system telemetry of a commercial EDR.

## What “better” must mean

The project may claim an advantage only when a public test demonstrates it. The intended differentiators are:

- **explainability:** every report ties each finding to its rule, normalized indicator, confidence, evidence kind, and available source, while recording the ruleset hash and coverage limits at report level;
- **privacy:** scanning and report generation work without network access, telemetry, uploads, or remote assets;
- **reproducibility:** the same version, ruleset, limits, and evidence produce the same ordered observations, apart from scan identifiers and timestamps;
- **safe failure:** unsupported STIX, encrypted backups, unsafe links, hostile archives, and resource-limit hits are explicit rather than silently treated as a pass;
- **interoperability:** MVT-compatible single-value STIX2 and existing MVT JSON results remain first-class inputs;
- **response quality:** recommendations distinguish evidence preservation from actions that change device state.

Release notes must link the test or evaluation behind any comparative security claim.

## Capability path

| Capability | v0.1 status | Acceptance gate for the next level |
|---|---|---|
| Local artifact triage | Implemented for bounded files, directories, ZIP, MVT JSON, and unencrypted iOS backups | Corpus tests for every supported adapter and malformed variant |
| IOC correlation | Native JSON and strict MVT-compatible single-value STIX2 | Versioned schema, duplicate/conflict policy, signed release bundles |
| Posture review | Explainable MDM, VPN, proxy, certificate, removal restriction, and MVT-detected-output observations | Documented false-positive corpus and contextual allow-listing |
| Guided report | Console, canonical JSON, and offline accessible HTML | User study measuring time to understand and escalate a synthetic case |
| Longitudinal baseline | Not implemented | Local snapshot format, explicit consent, deterministic diff, retention controls, and drift tests |
| Diagnostic acquisition | Manual input today | A separately reviewed collector that uses supported Apple workflows and preserves chain-of-custody metadata |
| Unknown-threat hunting | Not implemented | Evidence-backed behavioral detectors with labeled evaluation data and calibrated confidence; no opaque “AI detected it” alert |
| Fleet/SOC workflow | Not implemented | Authenticated API, tenant isolation, audit log, SIEM schema, and privacy review |
| Continuous on-device visibility | Research only | Feasibility validated against public Apple APIs/entitlements, battery/privacy budgets, and an explicit statement of unavailable telemetry |

## Planned increments

### v0.2 — Coverage and baseline

- adapter/module coverage manifest in every report;
- local baseline snapshots and deterministic change detection;
- allow-listing scoped by organization/device context without suppressing raw evidence;
- SARIF or another documented interchange output only if it maps findings without semantic loss;
- larger synthetic and open, legally redistributable evaluation corpus.

### v0.3 — Trusted rule supply

- signed, versioned rule releases with an offline verification command;
- conflict, revocation, expiration, and stale-indicator policy;
- provenance validation and reproducible bundle builds;
- optional update tooling kept separate from the network-free scanner.

### v0.4 — Guided acquisition and response

- supported, consent-driven acquisition assistant;
- chain-of-custody manifest and source hashes;
- role-specific response playbooks for individuals, incident responders, and SOC analysts;
- export adapters for case-management/SIEM systems without automatic disclosure.

### v1 — Evaluated mobile threat workflow

v1 requires published evaluation results, stable schemas, migration guidance, independent security review, and no unresolved critical findings. A native companion or continuous telemetry component is in scope only after its visibility and limitations are demonstrated on real supported platform interfaces.

## Explicit non-goals

- claiming a device is clean because no known IOC matched;
- reverse engineering or weaponizing exploit chains;
- uploading personal diagnostics by default;
- using a model-generated risk score without labeled evaluation and calibration;
- copying another vendor's interface, branding, private detections, or threat intelligence.
