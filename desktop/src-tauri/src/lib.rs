use std::{path::{Path, PathBuf}, sync::Mutex};
use haris::{approval::{authorize_with_decision, ApprovalDecision, ApprovalError, ApprovalSession}, audit::AuditLog, policy::{Decision, Operation, Policy}, snapshots, workspace::Workspace};
use tauri::{Manager, State};

const MAX_WRITE_BYTES: usize = 1024 * 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_AUDIT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default)]
struct DesktopState { policy: Option<Policy>, workspace: Option<Workspace>, approvals: ApprovalSession, pending: Option<PendingAction>, next_request_id: u64 }
struct SetupState { inner: Mutex<DesktopState>, audit_path: PathBuf, snapshot_store: PathBuf }
#[derive(Clone)]
enum PendingOperation { Read, Write { contents: String }, SnapshotCreate { session: String }, SnapshotRollback { session: String } }
#[derive(Clone)]
struct PendingAction { id: u64, operation: Operation, resource: String, relative_path: PathBuf, action: PendingOperation }
#[derive(serde::Serialize)]
struct PolicySummary { path: String, version: u32, rules: usize, allow: usize, ask: usize, deny: usize }
#[derive(serde::Serialize)]
struct WorkspaceSummary { path: String }
#[derive(serde::Serialize)]
struct AuditSummary { records: u64, final_hash: String, contents: String }
#[derive(serde::Serialize)]
struct ActionResponse { status: String, operation: String, resource: String, pending_id: Option<u64>, contents: Option<String>, message: String }

fn audit(path: &Path, event: &str, details: &str) -> Result<(), String> {
    AuditLog::record(Some(path), event, details).map_err(|e| format!("Audit log unavailable; operation blocked: {e}"))
}
fn response(status: &str, op: Operation, resource: &str, id: Option<u64>, contents: Option<String>, message: &str) -> ActionResponse {
    ActionResponse { status: status.into(), operation: format!("{op:?}"), resource: resource.into(), pending_id: id, contents, message: message.into() }
}
fn perform(workspace: &Workspace, log: &Path, store: &Path, pending: &PendingAction) -> Result<Option<String>, String> {
    let (event, result) = match &pending.action {
        PendingOperation::Read => ("file", workspace.read_file(&pending.relative_path).map(Some).map_err(|e| e.to_string())),
        PendingOperation::Write { contents } => ("file", workspace.write_file(&pending.relative_path, contents).map(|_| None).map_err(|e| e.to_string())),
        PendingOperation::SnapshotCreate { session } => ("snapshot.create", snapshots::create(workspace.root(), store, session).map(|info| Some(format!("Snapshot '{}' created · {} files · {} directories", info.session, info.files, info.directories))).map_err(|e| e.to_string())),
        PendingOperation::SnapshotRollback { session } => ("snapshot.rollback", snapshots::rollback(workspace.root(), store, session).map(|info| Some(format!("Workspace restored from '{}' · {} files · {} directories", info.session, info.files, info.directories))).map_err(|e| e.to_string())),
    };
    match result {
        Ok(value) => { audit(log, &format!("{event}.completed"), &format!("operation={:?} resource={:?}", pending.operation, pending.resource))?; Ok(value) }
        Err(error) => { audit(log, &format!("{event}.failed"), &format!("operation={:?} resource={:?} error={error}", pending.operation, pending.resource))?; Err(error) }
    }
}
fn request(inner: &mut DesktopState, log: &Path, store: &Path, operation: Operation, path: PathBuf, action: PendingOperation) -> Result<ActionResponse, String> {
    if inner.pending.is_some() { return Err("Resolve the existing approval request before starting another action.".into()); }
    let policy = inner.policy.as_ref().ok_or("Load a valid policy first.")?;
    let workspace = inner.workspace.as_ref().ok_or("Connect a workspace first.")?;
    let resource = path.to_str().ok_or("The workspace path must be valid UTF-8.")?.to_owned();
    let decision = policy.decide(operation, &resource);
    audit(log, "policy.decision", &format!("operation={operation:?} resource={resource:?} decision={decision:?}"))?;
    match authorize_with_decision(policy, operation, &resource, &mut inner.approvals, None) {
        Ok(()) => {
            audit(log, if decision == Decision::Ask { "approval.remembered" } else { "authorization.granted" }, &format!("operation={operation:?} resource={resource:?}"))?;
            let pending = PendingAction { id: 0, operation, resource: resource.clone(), relative_path: path, action };
            let contents = perform(workspace, log, store, &pending)?;
            Ok(response("completed", operation, &resource, None, contents, "Operation completed and recorded in the audit log."))
        }
        Err(ApprovalError::ApprovalRequired { .. }) => {
            inner.next_request_id = inner.next_request_id.wrapping_add(1).max(1);
            let id = inner.next_request_id;
            audit(log, "approval.requested", &format!("request_id={id} operation={operation:?} resource={resource:?}"))?;
            inner.pending = Some(PendingAction { id, operation, resource: resource.clone(), relative_path: path, action });
            Ok(response("approval_required", operation, &resource, Some(id), None, "This action is waiting for your decision."))
        }
        Err(error) => {
            audit(log, "authorization.denied", &format!("operation={operation:?} resource={resource:?} reason={error}"))?;
            Err(error.to_string())
        }
    }
}

#[tauri::command]
fn validate_policy(path: String, state: State<'_, SetupState>) -> Result<PolicySummary, String> {
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    inner.policy = None; inner.pending = None; inner.approvals = ApprovalSession::default();
    let requested = PathBuf::from(path.trim());
    if requested.as_os_str().is_empty() { return Err("Enter the path to a policy file.".into()); }
    let canonical = std::fs::canonicalize(&requested).map_err(|e| format!("Cannot access policy file: {e}"))?;
    if !canonical.is_file() { return Err("The selected policy path is not a regular file.".into()); }
    let policy = Policy::from_path(&canonical).map_err(|e| e.to_string())?;
    let mut summary = PolicySummary { path: canonical.display().to_string(), version: policy.version, rules: policy.rules.len(), allow: 0, ask: 0, deny: 0 };
    for rule in &policy.rules { match rule.decision { Decision::Allow => summary.allow += 1, Decision::Ask => summary.ask += 1, Decision::Deny => summary.deny += 1 } }
    inner.policy = Some(policy); Ok(summary)
}
#[tauri::command]
fn validate_workspace(path: String, state: State<'_, SetupState>) -> Result<WorkspaceSummary, String> {
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    inner.workspace = None; inner.pending = None; inner.approvals = ApprovalSession::default();
    let requested = PathBuf::from(path.trim());
    if requested.as_os_str().is_empty() { return Err("Enter the path to a workspace folder.".into()); }
    let workspace = Workspace::open(&requested).map_err(|e| e.to_string())?;
    let summary = WorkspaceSummary { path: workspace.root().display().to_string() };
    inner.workspace = Some(workspace); Ok(summary)
}
#[tauri::command]
fn verify_audit(state: State<'_, SetupState>) -> Result<AuditSummary, String> {
    let _inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    if !state.audit_path.exists() { return Ok(AuditSummary { records: 0, final_hash: "0000000000000000000000000000000000000000000000000000000000000000".into(), contents: String::new() }); }
    let metadata = std::fs::metadata(&state.audit_path).map_err(|e| format!("Cannot access audit log: {e}"))?;
    if metadata.len() > MAX_AUDIT_BYTES {
        return Err("Audit log exceeds the 2 MiB viewer limit. The full file remains on disk.".into());
    }
    let verification = AuditLog::verify(&state.audit_path).map_err(|e| format!("Audit integrity verification failed: {e}"))?;
    let contents = std::fs::read_to_string(&state.audit_path).map_err(|e| format!("Cannot read verified audit log: {e}"))?;
    Ok(AuditSummary { records: verification.records, final_hash: verification.final_hash, contents })
}

#[tauri::command]
fn request_file_read(path: String, state: State<'_, SetupState>) -> Result<ActionResponse, String> {
    if path.len() > MAX_PATH_BYTES { return Err("The file path is too long.".into()); }
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    request(&mut inner, &state.audit_path, &state.snapshot_store, Operation::FileRead, PathBuf::from(path), PendingOperation::Read)
}
#[tauri::command]
fn request_file_write(path: String, contents: String, state: State<'_, SetupState>) -> Result<ActionResponse, String> {
    if path.len() > MAX_PATH_BYTES { return Err("The file path is too long.".into()); }
    if contents.len() > MAX_WRITE_BYTES { return Err("Writes are limited to 1 MiB per operation.".into()); }
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    request(&mut inner, &state.audit_path, &state.snapshot_store, Operation::FileWrite, PathBuf::from(path), PendingOperation::Write { contents })
}
fn queue_snapshot_approval(inner: &mut DesktopState, log: &Path, operation: Operation, resource: String, action: PendingOperation) -> Result<ActionResponse, String> {
    if inner.pending.is_some() { return Err("Resolve the existing approval request before starting another action.".into()); }
    inner.next_request_id = inner.next_request_id.wrapping_add(1).max(1);
    let id = inner.next_request_id;
    audit(log, "approval.requested", &format!("request_id={id} operation={operation:?} resource={resource:?}"))?;
    inner.pending = Some(PendingAction { id, operation, resource: resource.clone(), relative_path: PathBuf::new(), action });
    Ok(response("approval_required", operation, &resource, Some(id), None, "Explicit human confirmation is required."))
}

#[tauri::command]
fn request_snapshot_create(session: String, state: State<'_, SetupState>) -> Result<ActionResponse, String> {
    if session.is_empty() || session.len() > 80 || !session.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("Snapshot ID must use 1–80 ASCII letters, digits, hyphens, or underscores.".into());
    }
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    let workspace = inner.workspace.as_ref().ok_or("Connect a workspace first.")?;
    let resource = workspace.root().to_string_lossy().into_owned();
    let policy = inner.policy.as_ref().ok_or("Load a valid policy first.")?;
    let decision = policy.decide(Operation::SnapshotCreate, &resource);
    audit(&state.audit_path, "policy.decision", &format!("operation=SnapshotCreate resource={resource:?} decision={decision:?}"))?;
    let authorization = {
        let DesktopState { policy, approvals, .. } = &mut *inner;
        authorize_with_decision(policy.as_ref().ok_or("Load a valid policy first.")?, Operation::SnapshotCreate, &resource, approvals, None)
    };
    match authorization {
        Ok(()) => {
            audit(&state.audit_path, "authorization.granted", &format!("operation=SnapshotCreate resource={resource:?}"))?;
            let pending = PendingAction { id: 0, operation: Operation::SnapshotCreate, resource: resource.clone(), relative_path: PathBuf::new(), action: PendingOperation::SnapshotCreate { session } };
            let workspace = inner.workspace.as_ref().ok_or("Workspace is no longer available.")?;
            let contents = perform(workspace, &state.audit_path, &state.snapshot_store, &pending)?;
            Ok(response("completed", Operation::SnapshotCreate, &resource, None, contents.clone(), contents.as_deref().unwrap_or("Snapshot created.")))
        }
        Err(ApprovalError::ApprovalRequired { .. }) => queue_snapshot_approval(&mut inner, &state.audit_path, Operation::SnapshotCreate, resource, PendingOperation::SnapshotCreate { session }),
        Err(error) => {
            audit(&state.audit_path, "authorization.denied", &format!("operation=SnapshotCreate resource={resource:?} reason={error}"))?;
            Err(error.to_string())
        }
    }
}

#[tauri::command]
fn request_snapshot_rollback(session: String, state: State<'_, SetupState>) -> Result<ActionResponse, String> {
    if session.is_empty() || session.len() > 80 || !session.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("Snapshot ID must use 1–80 ASCII letters, digits, hyphens, or underscores.".into());
    }
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    let workspace = inner.workspace.as_ref().ok_or("Connect a workspace first.")?;
    let resource = format!("{}::{session}", workspace.root().to_string_lossy());
    let policy = inner.policy.as_ref().ok_or("Load a valid policy first.")?;
    let decision = policy.decide(Operation::SnapshotRollback, &resource);
    audit(&state.audit_path, "policy.decision", &format!("operation=SnapshotRollback resource={resource:?} decision={decision:?}"))?;
    if decision == Decision::Deny {
        audit(&state.audit_path, "authorization.denied", &format!("operation=SnapshotRollback resource={resource:?}"))?;
        return Err("Policy denies restoring this snapshot.".into());
    }
    // A rollback always pauses for a fresh, one-time human confirmation, even when policy says allow.
    queue_snapshot_approval(&mut inner, &state.audit_path, Operation::SnapshotRollback, resource, PendingOperation::SnapshotRollback { session })
}

#[tauri::command]
fn resolve_approval(request_id: u64, decision: String, state: State<'_, SetupState>) -> Result<ActionResponse, String> {
    let human = match decision.as_str() { "allow_once" => ApprovalDecision::AllowOnce, "allow_remember" => ApprovalDecision::AllowAndRemember, "deny" => ApprovalDecision::Deny, _ => return Err("Unknown approval decision.".into()) };
    let mut inner = state.inner.lock().map_err(|_| "Application state unavailable; restart Haris.".to_owned())?;
    let pending = inner.pending.take().ok_or("There is no pending approval.")?;
    if pending.id != request_id { inner.pending = Some(pending); return Err("Approval request is stale or does not match.".into()); }
    if matches!(&pending.action, PendingOperation::SnapshotRollback { .. }) {
        if human == ApprovalDecision::Deny {
            audit(&state.audit_path, "approval.denied", &format!("request_id={} operation=SnapshotRollback resource={:?}", pending.id, pending.resource))?;
            return Ok(response("denied", pending.operation, &pending.resource, None, None, "Restore denied. The workspace was not changed."));
        }
        if human != ApprovalDecision::AllowOnce {
            audit(&state.audit_path, "approval.denied", &format!("request_id={} operation=SnapshotRollback resource={:?} reason=one_time_confirmation_required", pending.id, pending.resource))?;
            return Ok(response("denied", pending.operation, &pending.resource, None, None, "Restore was not performed. Snapshot rollback only accepts a one-time confirmation."));
        }
    }
    let policy = inner.policy.as_ref().ok_or("Policy is no longer available.")?;
    let workspace = inner.workspace.as_ref().ok_or("Workspace is no longer available.")?;
    let authorization = {
        let DesktopState { policy, approvals, .. } = &mut *inner;
        authorize_with_decision(policy.as_ref().ok_or("Policy is no longer available.")?, pending.operation, &pending.resource, approvals, Some(human))
    };
    if let Err(error) = authorization {
        audit(&state.audit_path, "approval.denied", &format!("request_id={} operation={:?} resource={:?} reason={error}", pending.id, pending.operation, pending.resource))?;
        return Err(error.to_string());
    }
    audit(&state.audit_path, "approval.granted", &format!("request_id={} operation={:?} resource={:?}", pending.id, pending.operation, pending.resource))?;
    let contents = perform(workspace, &state.audit_path, &state.snapshot_store, &pending)?;
    Ok(response("completed", pending.operation, &pending.resource, None, contents, "Your decision was applied. The operation completed and was recorded."))
}
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default().setup(|app| {
        let data_dir = app.path().app_data_dir()?;
        std::fs::create_dir_all(&data_dir)?;
        let snapshot_store = data_dir.join("snapshots");
        std::fs::create_dir_all(&snapshot_store)?;
        app.manage(SetupState { inner: Mutex::new(DesktopState::default()), audit_path: data_dir.join("audit.jsonl"), snapshot_store });
        Ok(())
    })
    .invoke_handler(tauri::generate_handler![validate_policy, validate_workspace, request_file_read, request_file_write, request_snapshot_create, request_snapshot_rollback, resolve_approval, verify_audit])
    .run(tauri::generate_context!()).expect("error while running Haris desktop application");
}