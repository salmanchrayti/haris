# Haris

<p align="center">
  <img alt="Rust" src="https://img.shields.io/badge/language-Rust-orange?logo=rust&logoColor=white">
  <img alt="Rust edition" src="https://img.shields.io/badge/Rust%20edition-2021-orange?logo=rust&logoColor=white">
  <img alt="Minimum Rust version" src="https://img.shields.io/badge/MSRV-1.78%2B-orange?logo=rust&logoColor=white">
  <img alt="CI" src="https://github.com/salmanchrayti/haris/actions/workflows/ci.yml/badge.svg?branch=main">
  <img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
</p>

**A security guard for AI coding agents.**

**Project author and creator:** Salman Chrayti (`@salmanchrayti`).

Haris is an open-source Rust project created and developed by Salman Chrayti. It is designed to put an explicit, inspectable security boundary around AI coding agents. It aims to enforce configurable policies for file access, command execution, and network destinations; request human approval for sensitive actions; and maintain tamper-evident audit records.

> **Development status:** The first public release, `v0.1.0`, includes the implemented work from Phases 0–12. This includes policy validation, guarded file and command operations, hash-chained audit logs, snapshots and rollback, best-effort secret redaction, human approval, an MCP proxy, optional Linux Bubblewrap sandboxing, release engineering, independently retained audit checkpoints, opt-in automatic audit integration, and fine-grained command policies that match the executable and complete argument vector. Important limitations remain: without `--sandbox`, child processes inherit the Haris process's operating-system privileges; path checks can race with concurrent workspace changes; automatic auditing is opt-in; and the audit log requires serialized writers. Do not rely on Haris alone to protect sensitive systems.

## 🎯 Goals

- Make agent permissions explicit, reviewable, and reproducible through YAML policies.
- Restrict file access to configured workspace paths and defend against traversal and symlink escapes.
- Mediate command execution with `allow`, `ask`, and `deny` decisions.
- Record security-relevant activity in an append-only, verifiable audit log.
- Provide snapshots and rollback to help recover from unwanted changes.
- Redact likely secrets from output and content shown to agents.
- Offer an MCP proxy for agents that use the Model Context Protocol.
- Add optional operating-system sandbox integrations where practical, while documenting their limits.

## 📊 Project status

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Repository scaffold, governance, and CI | Complete |
| 1 | YAML policy parser, validator, and `policy check` | Implemented on `main` |
| 2 | Guarded command runner and safe file access | Implemented on `main` |
| 3 | SHA-256 hash-chained JSONL audit log and verification | Implemented on `main` |
| 4 | Session snapshots and rollback | Complete on `main` |
| 5 | Secret detection and redaction | Complete on `main` |
| 6 | Human approval terminal UI | Implemented on `main` |
| 7 | MCP proxy mode with guarded read, write, and command tools | Implemented on `main` |
| 8 | Optional OS-level sandboxing | Implemented on `main` (Linux/Bubblewrap adapter) |
| 9 | Release engineering | Implemented on `main` |
| 10 | Independently retained audit checkpoints | Implemented on `main` |
| 11 | Automatic audit integration | Implemented on `main` |
| 12 | Fine-grained command policies | Implemented on `main` |

Phases 0–12 are implemented on `main` and included in the `v0.1.0` release. Do not assume a feature provides protection beyond its documented and tested scope.

## 📜 Policy format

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
    arguments: [status]
    decision: allow
```

Supported operations are `file_read`, `file_write`, `command`, and `network`. Supported decisions are `allow`, `ask`, and `deny`. Rules match exact operation/resource pairs; unmatched requests default to `deny`. `ask` displays a terminal approval screen. The operator can allow once, allow the exact operation/resource pair for the current process session, or deny. Denial, invalid input, and end-of-file all fail closed.

Validate a policy with:

```sh
cargo run -- policy check ./haris.yml
```

## 📁 Guarded file access

File paths are relative to the selected workspace. Absolute paths, parent-directory traversal, and symlink components are rejected. The parent directory must already exist for writes.

```sh
haris file read --policy ./haris.yml --workspace ./project src/main.rs
haris file write --policy ./haris.yml --workspace ./project notes.txt "hello"
```

The policy resource must exactly match the path argument (for example, `src/main.rs`). Workspace checks are defense in depth, not race-free capability-based filesystem isolation.

## 🛡️ Policy-gated command execution

```sh
haris run --policy ./haris.yml --workspace ./project -- git status
```

The policy matches the executable and its complete argument vector. For `git status`, include `arguments: [status]`; omitting `arguments` matches only a zero-argument invocation. Haris does not invoke a shell or interpret shell syntax. A policy decision of `allow` runs immediately; `ask` requests operator approval; `deny` blocks execution.

**Important limitation:** setting the child's working directory does not confine the child process to that directory. The child inherits the caller's operating-system privileges, environment, and ordinary access to host resources. Do not allow untrusted or arbitrary executables and do not treat this feature as OS sandboxing. Network rules are not enforced in this phase.

## 🧱 Optional OS-level sandboxing (Phase 8)

Command execution can be explicitly isolated on Linux with Bubblewrap. Install `bwrap`, then use `--sandbox`:

~~~sh
haris run --sandbox --policy ./haris.yml --workspace ./project -- git status
haris mcp --sandbox --policy ./haris.yml --workspace ./project
~~~

The adapter creates isolated namespaces including a network namespace, mounts `/usr` read-only, mounts only the selected workspace as writable, provides `/dev`, `/proc`, and a temporary `/tmp`, and clears the inherited environment. The executable must resolve inside the workspace or `/usr`. If Bubblewrap is missing or sandbox setup fails, Haris refuses to run the command; it never silently falls back to ordinary execution.

This adapter is currently Linux-only. On macOS and Windows, `--sandbox` fails closed until native adapters are implemented and reviewed. Sandboxing is opt-in and applies to command execution (including MCP `run_command`), not to Haris file operations. It does not impose CPU, memory, process-count, or disk quotas. See [sandboxing details](docs/sandboxing.md).

## 🔍 Audit log

Phase 3 provides a JSON Lines audit log. Each record includes a sequence number, Unix timestamp, event name, details, previous-record hash, and SHA-256 digest.

Append a record:

```sh
haris log append --log ./haris-audit.jsonl --event file_read --details "src/main.rs"
```

Verify the complete chain:

```sh
haris log verify ./haris-audit.jsonl
```

A hash chain alone cannot detect removal of a valid suffix. Create a checkpoint and retain it independently (for example, in a separate account or immutable storage):

```sh
haris log checkpoint ./haris-audit.jsonl --output ./audit-head.checkpoint.json
haris log verify ./haris-audit.jsonl --checkpoint ./audit-head.checkpoint.json
```

Checkpoint creation refuses to overwrite an existing file. Create a new checkpoint after later appends and preserve earlier checkpoints as needed. A checkpoint stored beside the log under the same attacker-controlled permissions does not protect against an attacker who can replace both files.

Verification detects modified records, reordered records, broken links, and removed records from the middle of a chain. A missing final newline is treated as an incomplete record. **A valid suffix truncation cannot be detected without an independently retained checkpoint.** Use `haris log checkpoint` and retain the resulting file separately from the log. The current implementation assumes a single writer; concurrent appends must be serialized. The log is not protected against a privileged attacker who can rewrite the file and recompute the entire chain. Do not put secrets in event details even though Phase 5 applies best-effort redaction; unknown or transformed secrets may still pass through.

## 🔐 Secret redaction

Phase 5 applies a best-effort text filter before workspace file contents are returned, before captured command stdout/stderr are displayed, and before audit event details are stored. It recognizes common credential assignments (such as `API_TOKEN`, `password`, and `client_secret`), bearer credentials, several common provider-token prefixes, and PEM private-key blocks.

Command output is captured and emitted after the child exits so secrets split across separate writes can still be detected. Child stdin remains inherited, but interactive full-screen programs that require a live stdout/stderr terminal are not supported by this capture mode. Non-UTF-8 output is decoded lossily before filtering.

**Important limitations:** this is not a complete DLP system. Unknown token formats, secrets encoded or transformed by the program, credentials embedded in binary data, and patterns outside the supported heuristics may pass through. Heuristics can also redact ordinary text that resembles a credential. This does not scan or rewrite files on disk, environment variables, command arguments, snapshot contents, or arbitrary data sent over the network. Treat secret redaction as defense in depth, never as permission to expose credentials to an untrusted agent.

## 💾 Workspace snapshots and rollback

Keep the snapshot store outside the workspace so the snapshot does not capture itself:

```sh
haris snapshot create --policy ./haris-policy.yaml --workspace ./project --store ../haris-snapshots before-agent-run
```

Restore that session:

```sh
haris rollback --policy ./haris-policy.yaml --workspace ./project --store ../haris-snapshots before-agent-run
```

Both commands require an explicit policy. `snapshot_create` matches the canonical workspace path; `snapshot_rollback` matches `<canonical-workspace-path>::<session-id>`. Use `ask` when a human decision should be required, or `allow` for a policy-authorized CLI operation. Unmatched resources are denied.

Snapshot creation rejects symbolic links and special filesystem entries rather than silently following or omitting them. It records regular-file SHA-256 hashes and a manifest. Rollback validates the complete snapshot before changing the live workspace, stages the replacement beside the workspace, then renames the old workspace aside before installing the staged copy. If installation fails, it attempts to restore the original directory. The snapshot store may be on another filesystem because files are copied; rollback staging and backup directories are created beside the workspace so the directory renames stay on the workspace filesystem. A process crash or power loss during the directory swap can still require manual recovery; rollback is not a filesystem transaction. Snapshot manifests are not signed, and an attacker able to modify both data and manifest can recompute hashes. File metadata such as ownership, ACLs, extended attributes, and timestamps is not preserved. Do not treat snapshots as a substitute for independent backups or version control.

## 🛠️ Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for build, test, and contribution instructions. Review [SECURITY.md](SECURITY.md) for the current security limitations.

## 🧭 Design principles

1. **Default deny:** unconfigured sensitive operations should not silently succeed.
2. **Least privilege:** permissions should be scoped to the smallest practical workspace and capability.
3. **Human control:** actions requiring approval must be visible and understandable.
4. **Auditability:** security decisions should leave verifiable records without logging secrets.
5. **Fail closed:** errors in policy loading or enforcement must not silently grant access.
6. **Honest guarantees:** documentation must distinguish implemented controls from best-effort defenses and platform limitations.

## 📚 Documentation

- [Architecture overview](docs/architecture.md)
- [Automatic audit integration (Phase 11)](docs/automatic-audit.md)
- [MCP proxy setup and security boundaries](docs/mcp.md)
- [OS-level sandboxing and platform support](docs/sandboxing.md)
- [Release procedure and published artifacts](docs/releasing.md)
- [Threat model](docs/threat-model.md)
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

## ⚖️ License

Haris is dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.

## 🙋 Human approval

Phase 6 routes policy decisions marked `ask` through a terminal approval prompt before a file read, file write, or command launch. The prompt shows the requested operation and exact resource and offers three choices: allow once, allow and remember that exact pair for the current process session, or deny. A remembered approval never overrides a later explicit `deny` rule and is not persisted across process restarts.

The approval UI uses ordinary line input and standard output; it does not switch the terminal into raw mode. It therefore works in regular shells, but it is not a full-screen keyboard-driven interface. Non-interactive input, end-of-file, and unrecognized answers are treated as denial. This phase does not add a daemon or a shared approval session across separate CLI invocations.

## ✍️ Author

**Salman Chrayti (سلمان شرايطي)**

Creator and original author of Haris.

- GitHub: [@salmanchrayti](https://github.com/salmanchrayti)
