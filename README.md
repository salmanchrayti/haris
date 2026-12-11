# Haris

**A security guard for AI coding agents.**

Haris is an open-source Rust tool designed to put an explicit, inspectable security boundary around AI coding agents. It aims to enforce configurable policies for file access, command execution, and network destinations; request human approval for sensitive actions; and maintain tamper-evident audit records.

> **Development status:** Early development. Haris is not yet a security boundary and must not be relied on to protect sensitive systems. Phase 1 implements policy parsing, validation, and decision evaluation only. It does not mediate or restrict actual operations.

## Goals

- Make agent permissions explicit, reviewable, and reproducible through YAML policies.
- Restrict file access to configured workspace paths and defend against traversal and symlink escapes.
- Mediate command execution with `allow`, `ask`, and `deny` decisions.
- Record security-relevant activity in an append-only, verifiable audit log.
- Provide snapshots and rollback to help recover from unwanted changes.
- Redact likely secrets from output and content shown to agents.
- Offer an MCP proxy for agents that use the Model Context Protocol.
- Add optional operating-system sandbox integrations where practical, while documenting their limits.

## Project status

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Repository scaffold, governance, and CI | Complete |
| 1 | YAML policy parser, validator, and `policy check` | In review |
| 2 | Guarded command runner and safe file access | Planned |
| 3 | Hash-chained audit log and verification | Planned |
| 4 | Session snapshots and rollback | Planned |
| 5 | Secret detection and redaction | Planned |
| 6 | Human approval TUI | Planned |
| 7 | MCP proxy mode | Planned |
| 8 | Optional OS-level sandboxing | Planned |
| 9 | Release engineering | Planned |

Until a feature is implemented and covered by tests, do not assume it exists or provides protection.

## Policy check

A policy document uses version 1 and exact-match rules:

```yaml
version: 1
rules:
  - name: read-source
    operation: file_read
    resource: src/main.rs
    decision: allow
  - name: review-config-edits
    operation: file_write
    resource: config/settings.toml
    decision: ask
  - name: deny-shell
    operation: command
    resource: "sh -c"
    decision: deny
```

Supported operations are `file_read`, `file_write`, `command`, and `network`. Supported decisions are `allow`, `ask`, and `deny`.

Validate a policy with:

```sh
cargo run -- policy check ./haris.yml
```

Rules match only when both operation and resource are exactly equal. Globs, regular expressions, inheritance, and implicit precedence are intentionally unsupported in this phase. Duplicate rule names and duplicate operation/resource targets are rejected. Unknown YAML fields and unsupported versions are rejected. A target with no matching rule evaluates to `deny`. An `ask` result is only a decision value; no approval interface exists yet.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, and contribution instructions. Review [SECURITY.md](SECURITY.md) for the current security limitations.

## Design principles

1. **Default deny:** unconfigured sensitive operations should not silently succeed.
2. **Least privilege:** permissions should be scoped to the smallest practical workspace and capability.
3. **Human control:** actions requiring approval must be visible and understandable.
4. **Auditability:** security decisions should leave verifiable records without logging secrets.
5. **Fail closed:** errors in policy loading or enforcement must not silently grant access.
6. **Honest guarantees:** documentation must distinguish implemented controls from best-effort defenses and platform limitations.

## Documentation

- [Architecture overview](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

## License

Haris is dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.

## AI-assisted development

Development of Haris is assisted by AI tools. Human maintainers remain responsible for reviewing, testing, and accepting all changes. AI assistance does not replace security review or establish that the software is safe.
