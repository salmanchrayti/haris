# Architecture Overview

This document describes the intended architecture and distinguishes implemented components from future design targets.

## Current implementation (Phases 1–8)

The policy module parses and validates versioned YAML documents, rejects unknown fields and invalid enum values, checks semantic constraints, and evaluates exact-match rules. A missing match returns `deny`.

The workspace module adds policy-gated file reads/writes and command launching. File paths must be workspace-relative; parent traversal, absolute paths, and symlink components are rejected. Commands are launched directly without shell parsing and require an exact `command` rule for the executable name. When explicitly requested, Linux command execution can be wrapped by Bubblewrap; this is opt-in and fails closed when the adapter cannot be used.

The audit module appends JSONL records linked by SHA-256 hashes. Verification checks record sequence numbers, previous-hash links, and the digest of each record. The chain starts from a fixed all-zero genesis hash.

The snapshots module copies regular files and directories to an external snapshot store, records a versioned manifest with SHA-256 file digests, and verifies the saved data before rollback. Rollback stages the restored tree beside the live workspace and uses directory renames to reduce the chance of partial replacement.

These controls are not a complete sandbox. Filesystem path checks are susceptible to time-of-check/time-of-use races if another process can concurrently modify the workspace. A launched child process runs with the caller's operating-system privileges and is not confined to the workspace. Snapshot rollback is not crash-atomic and does not preserve all filesystem metadata. Network policy decisions are not yet enforced.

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

## Audit chain format

Each JSONL record contains `sequence`, `timestamp`, `event`, `details`, `previous_hash`, and `hash`. The hash is SHA-256 over a deterministic JSON encoding of the first five fields in that fixed order. The first record points to a 64-character all-zero genesis value. Later records point to the immediately preceding record's hash.

The implementation currently assumes a single writer. Concurrent appenders must be externally serialized. A hash chain detects modification and broken interior links, but cannot detect deletion of a valid suffix unless a chain-head checkpoint is retained independently. `haris log checkpoint` creates a non-overwriting checkpoint; `haris log verify --checkpoint` compares the verified record count and final digest against it. A checkpoint stored under the same attacker-controlled permissions as the log does not provide independent protection. The chain and checkpoint are not authenticated signatures and do not stop an attacker who can replace both.

## Recovery snapshots

A snapshot manifest lists normalized relative paths, entry types, read-only flags, and SHA-256 digests for regular files. Symlinks and special filesystem entries are rejected. Rollback validates all listed data before preparing a replacement tree. The snapshot store must be outside the workspace. Directory replacement uses a sibling staging directory and backup rename; it reduces partial-write risk but is not atomic across process crashes or power loss.

The snapshot format is versioned and currently preserves file bytes, directory structure, and read-only status only. Ownership, timestamps, ACLs, extended attributes, and platform-specific metadata are not retained. The manifest is not signed or externally anchored.

## Secret redaction (Phase 5)

The redaction module applies heuristic filters to workspace file-read text, captured command stdout/stderr, and audit event details before they are returned or persisted. It recognizes common sensitive key names, bearer credentials, selected provider-token prefixes, and PEM private-key blocks. Command output is buffered until process exit to prevent credentials split across separate writes from bypassing the filter. This changes output behavior: stdin remains inherited, but interactive full-screen programs requiring a live stdout/stderr terminal are not supported. Non-UTF-8 output is decoded lossily.

This is best-effort defense in depth, not comprehensive secret detection. It does not inspect disk contents in place, environment variables, command arguments, snapshots, or network traffic, and unknown or transformed secrets may pass through.

## Planned components

- **Policy:** parse and validate YAML configuration; reject ambiguous or invalid rules.
- **Decision engine:** produce explicit allow, ask, or deny decisions.
- **Execution boundary:** constrain file operations and child processes to configured capabilities.
- **Approval UI:** present sensitive actions and their context before execution.
- **Audit:** append structured events and detect modification or truncation.
- **Recovery:** snapshot workspace state and support session rollback.
- **MCP proxy:** expose mediated tools to compatible agents (implemented in Phase 7).
- **OS sandbox adapter:** optionally execute CLI and MCP commands in Linux Bubblewrap namespaces (Phase 8); macOS and Windows adapters remain unsupported.
- **Platform adapters:** optionally use OS-specific restrictions where available, documenting what they enforce and how they fail.

## MCP proxy (Phase 7)

The MCP server uses newline-delimited JSON-RPC over standard input and output.
It loads one policy and one workspace root at startup, then exposes only three
tools: `read_file`, `write_file`, and `run_command`. Each tool performs the
same exact-match policy check and delegates file access or command execution
to the existing guarded workspace layer. Command arguments are passed as an
array without shell parsing; MCP child stdin is disconnected so child
processes cannot consume protocol messages. Returned file and command text
passes through the existing best-effort redaction filter.

MCP protocol output is kept on stdout. Rules marked `ask` use a separate
controlling terminal for approval and fail closed when no terminal is
available. Approval memory is scoped to the MCP server process. The server is
local stdio only; it does not open a network listener or implement network
policy enforcement. Policy changes require restarting the process.

## OS-level sandboxing (Phase 8)

The optional Linux adapter invokes Bubblewrap only after Haris policy authorization. It creates isolated namespaces, including a network namespace, mounts `/usr` read-only, mounts the selected workspace writable at `/workspace`, provides `/dev`, `/proc`, and a temporary `/tmp`, and clears inherited environment variables. The executable must resolve inside the workspace or `/usr`. A missing runtime or any setup error is fatal; there is no unsandboxed fallback. The adapter is opt-in for both `haris run` and MCP `run_command`.

macOS and Windows currently have no adapter; requesting `--sandbox` there returns an unsupported-platform error. The adapter does not impose resource quotas and does not sandbox Haris file read/write operations. Bubblewrap and Linux namespace configuration remain part of the trusted computing base.

## Security boundaries

A userspace wrapper cannot automatically guarantee containment against a malicious process with the same privileges, kernel vulnerabilities, inherited handles, or unsafe host configuration. The current command runner does not provide process containment. The current filesystem checks reject common traversal and symlink escapes but are not race-free against concurrent hostile mutation. The audit chain is tamper-evident only relative to a trusted retained chain head; it is not a signed or externally anchored log. Each platform adapter must document what it enforces, what it cannot enforce, and how it fails.

The architecture will be refined alongside implementation and adversarial testing.

## Human approval (Phase 6)

Policy decisions marked `ask` are presented to the operator before guarded file reads, file writes, and command launches. The terminal prompt identifies the operation and exact resource and supports one-time approval, exact-target approval remembered in the current process session, or denial. The default and every invalid/non-interactive response deny the operation. Remembered approvals are process-local and cannot override an explicit `deny` policy decision.

The current interface is a dependency-free line-oriented terminal UI, not a raw-mode full-screen TUI. It avoids introducing terminal-control dependencies in this phase; a richer keyboard-driven interface can be added separately. Approval state is not shared across independent CLI processes.
