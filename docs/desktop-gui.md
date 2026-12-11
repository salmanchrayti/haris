# Phase 13 — Desktop GUI

## Goal

Add a desktop application for non-technical users while preserving the existing CLI and MCP interfaces. All interfaces must use the same Rust policy and guarded-operation implementation. The GUI must never implement a parallel or weaker authorization path.

## Current baseline

- The repository is a single Rust package whose `src/main.rs` owns the CLI and declares the existing modules.
- Policy parsing and evaluation, workspace operations, audit logging, snapshots, approvals, and MCP are implemented in Rust modules.
- The current release `v0.1.0` is CLI-only. This phase does not rewrite or replace that release.
- The current approval flow is terminal-oriented. A desktop approval flow therefore requires an explicit core API for pending requests and user decisions; it must not simulate approval by silently allowing an operation.

## Architecture decision

Use a separate Tauri 2 desktop package that depends on Haris as a Rust library:

- Extract the existing modules into `src/lib.rs`; keep the current CLI as a thin binary using that library.
- Add a desktop package under `desktop/` with a Tauri 2 Rust backend and a web-based frontend.
- Expose a small, typed set of Tauri commands. The backend owns policy loading, workspace selection, authorization, execution, audit, and approval state.
- Reuse the same policy, workspace, audit, snapshot, and redaction implementation as the CLI and MCP.
- Do not expose arbitrary shell execution, raw filesystem access, or unrestricted process spawning to frontend JavaScript.
- Do not add a network listener. Keep the desktop bridge local to the Tauri application.
- Preserve fail-closed behavior: missing/invalid policy, unavailable audit storage, malformed requests, and unresolved approvals must not grant access.

## Delivery sequence

1. **13.1 — Core library boundary:** extract modules into `src/lib.rs`; keep CLI behavior and command syntax unchanged; add regression checks.
2. **13.2 — Desktop shell:** add the Tauri 2 application and a minimal polished window, with no privileged operation exposed yet.
3. **13.3 — Policy and workspace setup:** validate an explicitly entered policy path and workspace folder through the shared Rust core; retain successful selections in application memory only; clear a previous selection when a new validation fails. No execution or file mutation is exposed in this step.
4. **13.4 — Guarded actions and approvals:** expose only typed operations backed by the shared core; implement explicit GUI approval decisions and fail-closed handling.
5. **13.5 — Audit and recovery views:** display audit events and snapshot/rollback workflows with confirmations for destructive actions.
6. **13.6 — Packaging and release:** build and verify Windows, macOS, and Linux desktop packages where supported; publish a new release only after platform checks pass.

## Phase 13.3 implementation boundary

- The desktop backend validates policy files with `Policy::from_path` and workspace folders with `Workspace::open`.
- Successfully validated `Policy` and `Workspace` values are held in Tauri-managed application memory; they are not persisted across restarts.
- A failed replacement attempt clears the previous in-memory selection, preventing stale state from being presented as the newly selected configuration.
- The frontend receives summaries only. It cannot read arbitrary files, write files, or execute commands through these setup commands.

## Security requirements

- Frontend input is untrusted; validate every command argument and path again in Rust.
- The GUI must not bypass exact-match policy decisions or the default-deny rule.
- An `ask` decision must pause and await an explicit human decision. Closing the dialog, timing out, or losing the UI connection denies the request.
- Audit failures must retain the existing fail-closed semantics.
- Destructive actions such as writes and rollback require clear target details and confirmation.
- Keep Tauri capabilities and permissions minimal; do not enable shell, filesystem, or HTTP plugins unless a reviewed feature requires them.
- Document platform-specific sandbox limitations honestly. The existing Bubblewrap adapter remains Linux-only and opt-in.
- Never claim the GUI provides stronger isolation than the underlying core and operating system actually enforce.

## Scope controls

- Do not change the published `v0.1.0` tag or its assets.
- Do not create a new release or tag during the initial implementation.
- Do not add workflow triggers that run CI on every branch push. Validate through the existing PR workflow when a reviewable change is ready.
- Keep each delivery step small and independently reviewable.
