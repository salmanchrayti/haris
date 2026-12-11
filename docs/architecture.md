# Architecture Overview

This document describes the intended architecture and distinguishes implemented components from future design targets.

## Current implementation (Phase 1)

The policy module parses a versioned YAML document, rejects unknown fields and invalid enum values, checks semantic constraints, and evaluates exact-match rules. A missing match returns `deny`.

The policy engine is not yet connected to file access, process execution, network access, an approval UI, or an audit log. Running `haris policy check` validates a document only; it does not enforce it.

## Intended request path

An AI coding agent should interact with the workspace through Haris rather than receiving unrestricted access to the host. Haris evaluates each requested operation against a validated policy, applies the relevant enforcement mechanism, and records the decision.

```text
AI coding agent
      |
      v
Haris interface (CLI or MCP proxy)
      |
      v
Policy parser and validator
      |
      v
Policy decision: allow / ask / deny
      |
      +---- ask ----> Human approval interface
      |
      v
Guarded file / process / network operation
      |
      v
Secret redaction and audit recording
```

## Planned components

- **Policy:** parse and validate YAML configuration; reject ambiguous or invalid rules.
- **Decision engine:** produce explicit allow, ask, or deny decisions.
- **Execution boundary:** constrain file operations and child processes to configured capabilities.
- **Approval UI:** present sensitive actions and their context before execution.
- **Audit:** append structured events and detect modification or truncation.
- **Recovery:** snapshot workspace state and support session rollback.
- **MCP proxy:** expose mediated tools to compatible agents.
- **Platform adapters:** optionally use OS-specific restrictions where available.

## Security boundaries

A userspace wrapper cannot automatically guarantee containment against a malicious process with the same privileges, kernel vulnerabilities, inherited handles, or unsafe host configuration. Each platform adapter must document what it enforces, what it cannot enforce, and how it fails.

The architecture will be refined alongside implementation and adversarial testing.
