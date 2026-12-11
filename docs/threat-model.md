# Threat Model

## Status

This is an initial, evolving threat model for a project under development. It does not claim that the current scaffold mitigates any threat.

## Assets

- Workspace source code and project files.
- Developer credentials and secrets accessible to the agent.
- Host filesystem and processes.
- Integrity and confidentiality of audit records.
- User approval decisions and policy configuration.

## Adversaries and failure modes

- An agent that is mistaken, over-permissive, or manipulated by hostile repository content.
- Malicious files, prompts, tool output, or dependencies that attempt to induce unsafe actions.
- Path traversal, symlink, race-condition, and command-injection attempts.
- Attempts to bypass approvals, alter logs, or expose credentials.
- Misconfiguration, parser ambiguity, platform-specific behavior, and implementation defects.

## Intended mitigations

- Explicit policies with allow, ask, and deny outcomes.
- Default-deny behavior for sensitive operations.
- Canonicalized path checks and defenses against symlink escapes and time-of-check/time-of-use races.
- Controlled process launch with a minimal environment and explicit working directory.
- Human approval for sensitive operations.
- Append-only audit events with cryptographic integrity verification.
- Secret redaction before content is displayed or returned.
- Optional operating-system sandboxing, with platform-specific guarantees documented.

These mitigations are planned and must not be considered present until implemented and tested.

## Out of scope / limitations

- A compromised kernel, hypervisor, or trusted host administrator.
- Hardware attacks and physical access.
- A guarantee that arbitrary untrusted code is harmless.
- Complete secret detection: heuristic redaction can miss unknown formats and can also produce false positives.
- Strong isolation from same-user processes unless a platform-specific mechanism demonstrably provides it.

## Security validation

Each implementation phase should add negative tests, adversarial cases, and documented residual risks. Claims must be limited to behavior verified on supported platforms.
