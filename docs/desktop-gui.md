# Phase 13 — Desktop GUI

## Goal

Add a desktop application for non-technical users while preserving the existing CLI and MCP interfaces. All interfaces must use the same Rust policy and guarded-operation implementation. The GUI must never implement a parallel or weaker authorization path.

## Architecture

- The root Rust package exposes the existing modules through src/lib.rs.
- The CLI remains a separate binary using that library.
- The desktop package uses Tauri 2 and depends on the root Haris library.
- Tauri commands are typed and narrowly scoped. Frontend JavaScript cannot invoke arbitrary shell commands or access the filesystem directly.
- Policy, workspace, approval, operation, and audit decisions are owned by the Rust backend.
- No network listener or broad Tauri filesystem/shell permissions are enabled.

## Delivery sequence

1. **13.1 — Core library boundary:** extract modules into src/lib.rs and keep CLI behavior unchanged.
2. **13.2 — Desktop shell:** add the Tauri application and initial interface.
3. **13.3 — Policy and workspace setup:** validate policy and workspace selections through the shared core.
4. **13.4 — Guarded file actions and approvals:** expose typed read/write operations, explicit GUI approvals, and fail-closed audit handling.
5. **13.5 — Audit and recovery views:** display audit events and add reviewed snapshot/rollback workflows.
6. **13.6 — Packaging and release:** build and verify supported desktop packages before any new release.

## Phase 13.4 implementation

- The backend exposes typed workspace-relative file read and write requests only.
- Reads use Workspace::read_file, including the shared path checks and secret redaction.
- Writes use Workspace::write_file and are limited to 1 MiB per request.
- Both operations evaluate the loaded policy using the same Operation and resource strings as the CLI.
- The shared authorize_with_decision API handles allow, ask, deny, and remembered approvals.
- An ask decision creates one pending request in Rust memory. It is bound to a backend-generated request ID, operation, relative path, and (for writes) exact content.
- The UI can resolve only the matching pending request. A missing, stale, or unknown decision does not grant access.
- Remembered approvals are cleared whenever the policy or workspace context is replaced.
- A hash-chained JSONL audit log is stored under the operating-system application-data directory. Audit persistence errors block operations.
- No arbitrary process execution, command runner, raw filesystem API, or unrestricted shell bridge is exposed.

## Security boundaries and limitations

- Policy and workspace selections and pending approvals are held in memory only. Closing the application discards them.
- The policy is evaluated again when a pending approval is resolved. A policy-level deny cannot be overridden by a human decision.
- Workspace path checks reject traversal and symbolic-link components. They are defense in depth, not a race-free OS sandbox.
- If an audit write fails before an operation, the operation is blocked. If the audit write after an operation fails, the error is reported but the completed operation cannot be undone.
- Desktop command execution, snapshot creation/rollback, and an audit viewer remain unimplemented.
- The desktop package has not yet been built or tested on Windows, macOS, or Linux. Do not treat the current branch as a release-ready binary.

## Scope controls

- The published v0.1.0 release and its assets remain unchanged.
- No release, tag, pull request, merge, or GitHub Actions run is created as part of this phase.
