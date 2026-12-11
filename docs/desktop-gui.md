# Phase 13 — Desktop GUI

## Goal

Provide a desktop application for non-technical users while preserving CLI and MCP interfaces. All interfaces share the same Rust policy and guarded-operation implementation.

## Architecture

- Root Rust package exposes existing modules through src/lib.rs.
- CLI remains a separate binary using that library.
- Desktop package uses Tauri 2 and depends on the root Haris library.
- Typed Tauri commands own policy, workspace, approval, operation, and audit decisions.
- No broad Tauri filesystem/shell permissions or network listener are enabled.

## Delivery sequence

1. **13.1 — Core library boundary:** extract modules into src/lib.rs and keep CLI behavior unchanged.
2. **13.2 — Desktop shell:** add Tauri application and initial interface.
3. **13.3 — Policy and workspace setup:** validate selections through the shared core.
4. **13.4 — Guarded file actions and approvals:** expose typed read/write operations, explicit GUI approvals, and fail-closed audit handling.
5. **13.5 — Audit integrity view:** verify the hash-chained JSONL audit log in the desktop app.
6. **13.6 — Snapshot lifecycle and packaging:** add policy-gated snapshot creation/restore, then build and verify Windows packages before release.

## Implemented capabilities

- Load and validate a Haris YAML policy and connect a workspace through shared Rust types.
- Read and write workspace-relative files using shared Workspace path checks; read output is redacted by the core.
- Enforce allow, ask, and deny policy decisions through shared authorize_with_decision.
- Hold one pending approval in Rust memory, bound to a backend-generated request ID, operation, path, and exact write contents.
- Support allow-once, allow-and-remember for this process, and deny.
- Persist a hash-chained JSONL audit log in the OS application-data directory. Audit persistence errors block operations.
- Verify the complete audit chain from the desktop UI before displaying it. The viewer caps display at 2 MiB without truncating or modifying the underlying file.
- Limit desktop writes to 1 MiB. No arbitrary shell command, raw filesystem API, or unrestricted network bridge is exposed.

## Security boundaries and limitations

- Policy, workspace, and pending approvals are in memory only. Closing the app discards them.
- Remembered approvals are cleared whenever policy or workspace selection is replaced.
- The policy is evaluated again when a pending approval is resolved. A policy-level deny cannot be overridden.
- Workspace path checks reject traversal and symbolic-link components, but are not a race-free OS sandbox.
- An audit failure before an operation blocks it. A post-operation audit failure is reported but cannot undo an already completed operation.
- Snapshot creation/rollback, command execution, and a persistent checkpoint UI are not yet exposed in the desktop app.
- The shared policy model now recognizes `snapshot_create` and `snapshot_rollback` as distinct exact-match operations. The desktop snapshot commands are not exposed until their approval and audit lifecycle is implemented.
- The desktop package has not yet been built or tested on Windows, macOS, or Linux. Do not treat this branch as a release-ready binary.

## Scope controls

- Published v0.1.0 release and assets remain unchanged.
- No release, tag, pull request, merge, or GitHub Actions run is created in this phase.
