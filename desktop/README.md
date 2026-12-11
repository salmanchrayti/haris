# Haris Desktop

The Tauri desktop frontend is a local control surface for the shared Haris Rust engine, not a second authorization implementation.

## Implemented desktop capabilities

- Load and validate a Haris YAML policy and connect a workspace through the shared Rust types.
- Read and write workspace-relative files using shared workspace path checks; read output is redacted by the core.
- Enforce exact allow, ask, and deny policy decisions through the shared authorize_with_decision API.
- Hold one pending approval request in Rust memory, bound to a backend-generated request ID, operation, path, and write contents.
- Support allow-once, allow-and-remember for this process, and deny.
- Persist a hash-chained audit log in the operating-system application-data directory. Audit failures block operations.
- Create workspace snapshots outside the workspace through the shared Rust engine, guarded by `snapshot_create` policy.
- Restore a named snapshot only after a fresh one-time human confirmation; policy deny blocks it, even policy allow cannot skip confirmation, and remembered approval is disabled.
- Create snapshots outside the workspace through the shared Rust snapshot engine, guarded by `snapshot_create` policy.
- Restore a named snapshot only after a fresh one-time human confirmation; policy deny always blocks it, and remembered approval is disabled.
- Limit desktop writes to 1 MiB. No arbitrary shell command, raw filesystem API, or network listener is exposed.

## Security boundaries

- Policy and workspace selections remain in memory and pending approvals are discarded when either selection is replaced or the app closes.
- The backend re-evaluates the loaded policy when applying an approval. Policy-level deny cannot be overridden.
- Workspace path checks reject traversal and symlink components, but are not a race-free OS sandbox.
- A post-operation audit failure is reported, but cannot undo an operation already completed.
- Snapshot listing and deletion are not exposed. Restore replaces the entire workspace with the verified snapshot.
- Command execution is not yet exposed in the desktop UI.

## Development

Install Tauri prerequisites and a compatible Tauri CLI 2.11.x release, then run cargo tauri dev or cargo tauri build from this directory. The CLI remains a separate frontend over the same Rust library.
