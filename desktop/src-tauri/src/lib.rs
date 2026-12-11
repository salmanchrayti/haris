use std::{
    path::PathBuf,
    sync::Mutex,
};

use haris::{
    policy::{Decision, Policy},
    workspace::Workspace,
};
use tauri::State;

#[derive(Default)]
struct SetupState {
    policy: Mutex<Option<Policy>>,
    workspace: Mutex<Option<Workspace>>,
}

#[derive(serde::Serialize)]
struct PolicySummary {
    path: String,
    version: u32,
    rules: usize,
    allow: usize,
    ask: usize,
    deny: usize,
}

#[derive(serde::Serialize)]
struct WorkspaceSummary {
    path: String,
}

#[tauri::command]
fn validate_policy(path: String, state: State<'_, SetupState>) -> Result<PolicySummary, String> {
    {
        let mut active = state
            .policy
            .lock()
            .map_err(|_| "Policy state is unavailable; restart Haris.".to_owned())?;
        *active = None;
    }

    let requested = PathBuf::from(path.trim());
    if requested.as_os_str().is_empty() {
        return Err("Enter the path to a policy file.".to_owned());
    }

    let canonical = std::fs::canonicalize(&requested)
        .map_err(|error| format!("Cannot access policy file: {error}"))?;
    if !canonical.is_file() {
        return Err("The selected policy path is not a regular file.".to_owned());
    }

    let policy = Policy::from_path(&canonical).map_err(|error| error.to_string())?;
    let mut summary = PolicySummary {
        path: canonical.display().to_string(),
        version: policy.version,
        rules: policy.rules.len(),
        allow: 0,
        ask: 0,
        deny: 0,
    };

    for rule in &policy.rules {
        match rule.decision {
            Decision::Allow => summary.allow += 1,
            Decision::Ask => summary.ask += 1,
            Decision::Deny => summary.deny += 1,
        }
    }

    let mut active = state
        .policy
        .lock()
        .map_err(|_| "Policy state is unavailable; restart Haris.".to_owned())?;
    *active = Some(policy);
    Ok(summary)
}

#[tauri::command]
fn validate_workspace(
    path: String,
    state: State<'_, SetupState>,
) -> Result<WorkspaceSummary, String> {
    {
        let mut active = state
            .workspace
            .lock()
            .map_err(|_| "Workspace state is unavailable; restart Haris.".to_owned())?;
        *active = None;
    }

    let requested = PathBuf::from(path.trim());
    if requested.as_os_str().is_empty() {
        return Err("Enter the path to a workspace folder.".to_owned());
    }

    let workspace = Workspace::open(&requested).map_err(|error| error.to_string())?;
    let summary = WorkspaceSummary {
        path: workspace.root().display().to_string(),
    };

    let mut active = state
        .workspace
        .lock()
        .map_err(|_| "Workspace state is unavailable; restart Haris.".to_owned())?;
    *active = Some(workspace);
    Ok(summary)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(SetupState::default())
        .invoke_handler(tauri::generate_handler![
            validate_policy,
            validate_workspace
        ])
        .run(tauri::generate_context!())
        .expect("error while running Haris desktop application");
}
