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
- Optional Linux command isolation through Bubblewrap namespaces (Phase 8); macOS and Windows remain unsupported and fail closed when sandboxing is requested.

These mitigations are planned and must not be considered present until implemented and tested. The Linux Bubblewrap command adapter is implemented in Phase 8 but remains opt-in; it is not a complete security boundary against kernel or host-level compromise.

## Out of scope / limitations

- A compromised kernel, hypervisor, or trusted host administrator.
- Hardware attacks and physical access.
- A guarantee that arbitrary untrusted code is harmless.
- Complete secret detection: heuristic redaction can miss unknown formats and can also produce false positives.
- Strong isolation from same-user processes unless a platform-specific mechanism demonstrably provides it.
- CPU, memory, process-count, and disk quotas (not provided by the Phase 8 adapter).
- OS sandboxing on macOS and Windows (not implemented in Phase 8).

## Security validation

Each implementation phase should add negative tests, adversarial cases, and documented residual risks. Claims must be limited to behavior verified on supported platforms.
