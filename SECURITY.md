# Security Policy

## Current security status

Haris is in early development. The current repository scaffold does **not** enforce policy, sandbox processes, protect files, redact secrets, or provide a tamper-evident audit log. Do not use this version as a security boundary or to protect sensitive data.

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in public issues.

Use GitHub's **Private vulnerability reporting** feature for this repository if it is enabled. If it is unavailable, contact the maintainer through a verified private channel listed on the maintainer's GitHub profile. Do not include exploit details or secrets in a public discussion.

Include, where safe:

- A concise description and potential impact.
- Affected commit, release, operating system, and configuration.
- Reproduction steps or a minimal proof of concept.
- Any known mitigations.

Allow maintainers reasonable time to investigate and coordinate a fix before public disclosure.

## Scope and expectations

The intended scope includes policy bypasses, unauthorized file or command access, audit-log tampering, secret disclosure, approval bypass, and sandbox escapes in implemented features.

A feature that is only planned is not yet a security control. Security claims must be tied to tested implementations and explicit assumptions.
