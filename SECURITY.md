# Security policy

## Supported versions

The latest code on the default branch receives security fixes during the v0.x development period. Tagged releases may be supported when listed in their release notes. There is no security SLA.

## Report a vulnerability privately

Use the repository’s **Security → Report a vulnerability** flow (a private GitHub security advisory). Include the affected version/commit, operating system and Python version, minimal synthetic reproduction, impact, and suggested mitigation if known.

Do **not** open a public issue containing an exploit, a real iOS backup, MVT output, log, Antiware report, message/contact data, Apple Account information, device identifier, credentials, or details that identify a targeted person. If private advisories are unavailable, open a public issue containing no sensitive technical detail and ask maintainers to establish a private channel.

Maintainers will respond on a best-effort basis, reproduce with synthetic data, coordinate a fix and disclosure, and credit reporters who want attribution. Never send original incident evidence merely to demonstrate a scanner bug.

## Suspected device compromise is not a project vulnerability

This repository is not an emergency response channel. Do not upload evidence to GitHub. Preserve the original material, use a separate trusted device if personal safety calls for it, and seek qualified assistance. Apple says its threat notifications are high-confidence alerts that should be taken seriously and recommends expert help; verify a notification by signing in directly at [`account.apple.com`](https://account.apple.com/), not by opening a message link. See [Apple’s official guidance](https://support.apple.com/en-us/102174).

## Safe handling

- Analyze a copy on an encrypted, access-controlled workstation.
- Keep output outside the evidence directory.
- Assume ZIP, SQLite, plist, JSON, HTML fields, native rules, and STIX2 are malicious input.
- Use only local rule files from a source you can identify and hash.
- Review coverage warnings and resource-limit hits.
- Protect JSON/HTML reports as sensitive evidence even though fields are minimized.
- Do not use `--force`-style overwrite behavior without confirming the exact output target.

The scanner is not a sandbox for arbitrary hostile files and cannot compensate for a compromised host or Python runtime. Read [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) before extending a parser.
