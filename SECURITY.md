# Security Policy

The relay carries private communication for people who may be at risk. We
take security reports seriously and appreciate responsible disclosure.

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a
security problem.**

Report it privately by either:

- using GitHub's **"Report a vulnerability"** button on the repository's
  *Security* tab (private vulnerability reporting), or
- emailing **admin@neomambi.com** with the subject `SECURITY: mesh-relay`.

Please include a description of the problem and its impact, the affected
version, steps to reproduce or a proof of concept, and any suggested fix.

## What to expect

- We acknowledge reports within **5 business days**.
- We keep you informed while we investigate and fix the issue.
- We aim to release a fix within **90 days**, sooner for severe issues, and
  coordinate the disclosure date with you.
- With your permission, we credit you in the release notes.

## Scope notes

The relay is designed so that a compromised server cannot read messages: it
only forwards Noise-encrypted payloads. It does learn metadata (sender and
recipient fingerprints, sizes, timing) — see the threat model in
[README.md](README.md#threat-model). Reports that reduce this metadata or that
let a client impersonate another fingerprint are especially welcome.
