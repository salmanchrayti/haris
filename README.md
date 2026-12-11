# Haris

**A security guard for AI coding agents.**

Haris is an open-source Rust tool designed to put an explicit, inspectable security boundary around AI coding agents. It aims to enforce configurable policies for file access, command execution, and network destinations; request human approval for sensitive actions; and maintain tamper-evident audit records.

> **Development status:** Early development. Phase 2 adds policy-gated file operations and a policy-gated command launcher. These are not a complete sandbox: child processes inherit the user's operating-system privileges and may access resources outside the workspace. Path checks also cannot eliminate races with another process concurrently modifying the workspace. Do not rely on Haris alone to protect sensitive systems.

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
| 2 | Guarded command runner and safe file access | In review |
| 3 | Hash-chained audit log and verification | Planned |
| 4 | Session snapshots and rollback | Planned |
| 5 | Secret detection and redaction | Planned |
| 6 | Human approval TUI | Planned |
| 7 | MCP proxy mode | Planned |
| 8 | Optional OS-level sandboxing | Planned |
| 9 | Release engineering | Planned |

Until a feature is implemented and covered by tests, do not assume it exists or provides protection.

## Policy format

A policy document uses version 1 and exact-match rules:

```yaml
version: 1
rules:
  - name: read-source
    operation: file_read
    resource: src/main.rs
    decision: allow
  - name: edit-config
    operation: file_write
    resource: config/settings.toml
    decision: ask
  - name: allow-git-status
    operation: command
    resource: git
    decision: allow
```

Supported operations are `file_read`, `file_write`, `command`, and `network`. Supported decisions are `allow`, `ask`, and `deny`. Rules match exact operation/resource pairs; unmatched requests default to `deny`. `ask` currently fails closed because the approval interface is not implemented.

Validate a policy with:

```sh
cargo run -- policy check ./haris.yml
```

## Guarded file access

File paths are relative to the selected workspace. Absolute paths, parent-directory traversal, and symlink components are rejected. The parent directory must already exist for writes.

```sh
haris file read --policy ./haris.yml --workspace ./project src/main.rs
haris file write --policy ./haris.yml --workspace ./project notes.txt "hello"
```

The policy resource must exactly match the path argument (for example, `src/main.rs`). The workspace checks are defense in depth, not race-free capability-based filesystem isolation.

## Policy-gated command execution

```sh
haris run --policy ./haris.yml --workspace ./project -- git status
```

The policy resource is the executable name (here, `git`). Haris does not invoke a shell or interpret shell syntax. Arguments are passed directly to the executable. A policy decision of `allow` is required; `ask` and `deny` stop execution.

**Important limitation:** setting the child's working directory does not confine the child process to that directory. The child inherits the caller's operating-system privileges, environment, and ordinary access to host resources. Do not allow untrusted or arbitrary executables and do not treat this feature as OS sandboxing. Network rules are not enforced in this phase.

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
