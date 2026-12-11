# Security Policy

## Current security status

Haris is in early development. Phase 1 validates policies; Phase 2 adds policy-gated file operations and command launching; Phase 3 adds a JSONL audit log with a SHA-256 hash chain; Phase 4 adds workspace snapshots and verified rollback; Phase 5 adds best-effort redaction of common secret patterns in selected text outputs. These controls are not a complete security boundary:

- File access rejects absolute paths, parent traversal, and symlink components, but standard path checks cannot eliminate time-of-check/time-of-use races against another process concurrently modifying the workspace.
- Child processes run with the caller's operating-system privileges. Their working directory is set to the workspace, but they are not sandboxed and can access other host resources permitted to the caller.
- Network policy decisions are not enforced.
- The audit log detects edits, reordering, and broken interior links, but cannot detect deletion of a valid suffix without an independently retained checkpoint. It is not signed or externally anchored. Concurrent writers must be serialized. A privileged attacker with write access can rewrite the log and recompute its hashes.
- Snapshot creation rejects symlinks and special files, and records SHA-256 digests for regular files. Rollback verifies the snapshot before replacing the workspace and attempts to restore the original directory if installation fails. A crash or power loss during replacement can still require manual recovery. Snapshot manifests are not signed; an attacker who can alter both snapshot data and manifest can recompute hashes. Ownership, timestamps, ACLs, extended attributes, and platform-specific metadata are not preserved.
- Common credential patterns are redacted from workspace file-read results, captured command stdout/stderr, and audit event details. This heuristic is incomplete and may miss unknown, encoded, binary, or transformed secrets; it may also produce false positives. It does not scrub files on disk, environment variables, command arguments, snapshots, or network traffic.
- Human approval, MCP proxying, and OS-level sandboxing are not implemented yet.

Do not use Haris alone to protect sensitive systems or run untrusted executables. Keep independent backups and version control; snapshots are a recovery aid, not a security boundary.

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

A feature that is only planned is not yet a security control.
