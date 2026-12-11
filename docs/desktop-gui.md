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
6. **13.6 — Snapshot lifecycle:** add policy-gated snapshot creation and one-time human-confirmed restore.
7. **13.8 — Native path selection:** add native file and folder pickers while retaining backend validation.

## Implemented capabilities

- Load and validate a Haris YAML policy and connect a workspace through shared Rust types. Native pickers select `.yaml`/`.yml` policy files and workspace directories; Rust still canonicalizes and validates both selections.
- Read and write workspace-relative files using shared Workspace path checks; read output is redacted by the core.
- Enforce allow, ask, and deny policy decisions through shared authorize_with_decision.
- Hold one pending approval in Rust memory, bound to a backend-generated request ID, operation, path, and exact write contents.
- Support allow-once, allow-and-remember for this process, and deny.
- Persist a hash-chained JSONL audit log in the OS application-data directory. Audit persistence errors block operations.
- Verify the complete audit chain from the desktop UI before displaying it. The viewer caps display at 2 MiB without truncating or modifying the underlying file.
- Create workspace snapshots in the OS application-data directory, outside the workspace, through the shared snapshot engine. Creation requires an exact `snapshot_create` policy rule. The resource is the canonical workspace path. A rollback rule matches `<canonical-workspace-path>::<snapshot-id>` exactly.
- Restore a named snapshot only after a fresh one-time human confirmation. A policy `deny` blocks restore; even a policy `allow` cannot skip the confirmation. Restore approval cannot be remembered for the session.
- Limit desktop writes to 1 MiB. No arbitrary shell command, raw filesystem API, or unrestricted network bridge is exposed.

## Policy examples

```yaml
version: 1
rules:
  - name: create-project-snapshot
    operation: snapshot_create
    resource: 'C:\Projects\my-project'
    decision: ask
  - name: restore-before-refactor
    operation: snapshot_rollback
    resource: 'C:\Projects\my-project::before-refactor-01'
    decision: ask
```

The resource strings must match the canonical workspace path shown by Haris exactly.

## Security boundaries and limitations

- Policy, workspace, and pending approvals are in memory only. Closing the app discards them.
- Remembered approvals are cleared whenever policy or workspace selection is replaced.
- The policy is evaluated again when a pending approval is resolved. A policy-level deny cannot be overridden.
- Workspace path checks reject traversal and symbolic-link components, but are not a race-free OS sandbox.
- An audit failure before an operation blocks it. A post-operation audit failure is reported but cannot undo an already completed operation.
- Snapshot IDs must be entered explicitly; snapshot listing and deletion are not exposed yet. A restore replaces the entire workspace with the verified snapshot.
- The desktop package has not yet been built or tested on Windows, macOS, or Linux. Do not treat this branch as a release-ready binary.

## Scope controls

- Published v0.1.0 release and assets remain unchanged.
- No release, tag, pull request, merge, or GitHub Actions run is created in this phase.
