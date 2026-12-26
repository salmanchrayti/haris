//! Workspace-scoped file access and policy-gated command execution.
//!
//! Path checks reject traversal and symlink components. They are defense in
//! depth, not a race-free OS sandbox: another process able to mutate the
//! workspace concurrently may race these checks. Command execution can opt in
//! to the separate OS sandbox adapter.

use std::{
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    approval::{authorize_command, command_resource, ApprovalSession},
    audit::AuditLog,
    policy::{Decision, Operation, Policy},
    redaction,
};

#[derive(Debug)]
pub enum GuardError {
    Io(std::io::Error),
    InvalidPath(String),
    Symlink(PathBuf),
    OutsideWorkspace(PathBuf),
    NotRegularFile(PathBuf),
    PolicyDenied {
        operation: Operation,
        resource: String,
        decision: Decision,
    },
    Approval(String),
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "workspace I/O error: {error}"),
            Self::InvalidPath(path) => write!(f, "invalid workspace-relative path: {path}"),
            Self::Symlink(path) => write!(
                f,
                "symbolic links are not allowed in workspace paths: {}",
                path.display()
            ),
            Self::OutsideWorkspace(path) => {
                write!(f, "path escapes the workspace: {}", path.display())
            }
            Self::NotRegularFile(path) => write!(f, "expected a regular file: {}", path.display()),
            Self::PolicyDenied {
                operation,
                resource,
                decision,
            } => {
                write!(f, "policy decision for {operation:?} {resource:?} is {decision:?}; only allow is executable")
            }
            Self::Approval(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for GuardError {}

impl From<std::io::Error> for GuardError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug)]
pub struct CommandOutput {
    pub status: std::process::ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    pub fn open(root: &Path) -> Result<Self, GuardError> {
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(GuardError::InvalidPath(root.display().to_string()));
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn checked_path(
        &self,
        relative: &Path,
        allow_missing_final: bool,
    ) -> Result<PathBuf, GuardError> {
        if relative.as_os_str().is_empty() || relative.is_absolute() {
            return Err(GuardError::InvalidPath(relative.display().to_string()));
        }

        let mut candidate = self.root.clone();
        let components: Vec<_> = relative.components().collect();
        if components.is_empty() {
            return Err(GuardError::InvalidPath(relative.display().to_string()));
        }

        for (index, component) in components.iter().enumerate() {
            let name = match component {
                Component::Normal(name) => name,
                _ => return Err(GuardError::InvalidPath(relative.display().to_string())),
            };
            candidate.push(name);
            let is_final = index + 1 == components.len();
            match fs::symlink_metadata(&candidate) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(GuardError::Symlink(candidate));
                    }
                    if !is_final && !metadata.is_dir() {
                        return Err(GuardError::InvalidPath(relative.display().to_string()));
                    }
                    if is_final && !metadata.is_file() && !metadata.is_dir() {
                        return Err(GuardError::NotRegularFile(candidate));
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && is_final
                        && allow_missing_final => {}
                Err(error) => return Err(GuardError::Io(error)),
            }
        }

        let parent = if allow_missing_final {
            candidate.parent().unwrap_or(&self.root)
        } else {
            &candidate
        };
        let canonical_parent = fs::canonicalize(parent)?;
        if !canonical_parent.starts_with(&self.root) {
            return Err(GuardError::OutsideWorkspace(canonical_parent));
        }
        if candidate.exists() {
            let canonical = fs::canonicalize(&candidate)?;
            if !canonical.starts_with(&self.root) {
                return Err(GuardError::OutsideWorkspace(canonical));
            }
        }
        Ok(candidate)
    }

    /// Read a workspace file and redact common secrets before returning text.
    pub fn read_file(&self, relative: &Path) -> Result<String, GuardError> {
        let path = self.checked_path(relative, false)?;
        if !path.is_file() {
            return Err(GuardError::NotRegularFile(path));
        }
        Ok(redaction::redact(&fs::read_to_string(path)?))
    }

    pub fn write_file(&self, relative: &Path, contents: &str) -> Result<(), GuardError> {
        let path = self.checked_path(relative, true)?;
        if path.exists() && !path.is_file() {
            return Err(GuardError::NotRegularFile(path));
        }
        fs::write(path, contents)?;
        Ok(())
    }

    /// Run a command after a policy check, emitting captured redacted output.
    pub fn run_command(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
        approvals: &mut ApprovalSession,
    ) -> Result<std::process::ExitStatus, GuardError> {
        self.run_command_inner(policy, program, args, approvals, false, None)
    }

    /// Run a command inside the optional OS sandbox after policy authorization.
    pub fn run_command_sandboxed(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
        approvals: &mut ApprovalSession,
    ) -> Result<std::process::ExitStatus, GuardError> {
        self.run_command_inner(policy, program, args, approvals, true, None)
    }

    /// Run a command and record its policy decision, approval, and outcome.
    /// Audit persistence errors prevent launch; a post-execution audit error is
    /// reported explicitly because the child may already have completed.
    pub fn run_command_audited(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
        approvals: &mut ApprovalSession,
        audit_log: &Path,
    ) -> Result<std::process::ExitStatus, GuardError> {
        self.run_command_inner(policy, program, args, approvals, false, Some(audit_log))
    }

    /// Sandboxed counterpart of run_command_audited.
    pub fn run_command_sandboxed_audited(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
        approvals: &mut ApprovalSession,
        audit_log: &Path,
    ) -> Result<std::process::ExitStatus, GuardError> {
        self.run_command_inner(policy, program, args, approvals, true, Some(audit_log))
    }

    fn run_command_inner(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
        approvals: &mut ApprovalSession,
        sandboxed: bool,
        audit_log: Option<&Path>,
    ) -> Result<std::process::ExitStatus, GuardError> {
        let decision = policy.decide_command(program, args);
        AuditLog::record(
            audit_log,
            "policy.decision",
            &format!(
                "operation=Command resource={:?} decision={decision:?}",
                command_resource(program, args)
            ),
        )
        .map_err(|error| {
            GuardError::Approval(format!("audit log unavailable; command denied: {error}"))
        })?;
        if let Err(error) = authorize_command(policy, program, args, approvals) {
            let event = if decision == Decision::Ask {
                "approval.denied"
            } else {
                "authorization.denied"
            };
            AuditLog::record(
                audit_log,
                event,
                &format!(
                    "operation=Command resource={:?}",
                    command_resource(program, args)
                ),
            )
            .map_err(|audit_error| {
                GuardError::Approval(format!("audit log unavailable: {audit_error}"))
            })?;
            return Err(GuardError::Approval(error.to_string()));
        }
        let event = if decision == Decision::Ask {
            "approval.granted"
        } else {
            "authorization.granted"
        };
        AuditLog::record(
            audit_log,
            event,
            &format!(
                "operation=Command resource={:?}",
                command_resource(program, args)
            ),
        )
        .map_err(|error| {
            GuardError::Approval(format!(
                "audit log unavailable after authorization: {error}"
            ))
        })?;

        let mut command = match self.command(program, args, sandboxed) {
            Ok(command) => command,
            Err(error) => {
                AuditLog::record(
                    audit_log,
                    "command.failed",
                    &format!("program={program:?} error={error}"),
                )
                .map_err(|audit_error| {
                    GuardError::Approval(format!(
                        "command setup failed and audit logging failed: {audit_error}"
                    ))
                })?;
                return Err(error);
            }
        };
        AuditLog::record(
            audit_log,
            "command.started",
            &format!("program={program:?} sandboxed={sandboxed}"),
        )
        .map_err(|error| {
            GuardError::Approval(format!(
                "audit log unavailable; command not launched: {error}"
            ))
        })?;
        let output = command
            .current_dir(&self.root)
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let output = match output {
            Ok(output) => output,
            Err(error) => {
                AuditLog::record(
                    audit_log,
                    "command.failed",
                    &format!("program={program:?} error={error}"),
                )
                .map_err(|audit_error| {
                    GuardError::Approval(format!(
                        "command launch failed and audit logging failed: {audit_error}"
                    ))
                })?;
                return Err(GuardError::Io(error));
            }
        };
        let status = output.status;
        AuditLog::record(
            audit_log,
            "command.exited",
            &format!(
                "program={program:?} exit_code={:?} success={}",
                status.code(),
                status.success()
            ),
        )
        .map_err(|error| {
            GuardError::Approval(format!(
                "command completed but audit logging failed: {error}"
            ))
        })?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        io::stdout().write_all(redaction::redact(&stdout).as_bytes())?;
        io::stderr().write_all(redaction::redact(&stderr).as_bytes())?;
        io::stdout().flush()?;
        io::stderr().flush()?;
        Ok(status)
    }

    /// Execute a command and return redacted output without writing to stdout.
    /// The caller MUST authorize the command first.
    pub fn run_command_captured(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<CommandOutput, GuardError> {
        self.run_command_captured_inner(program, args, false)
    }

    /// Captured command execution inside the optional OS sandbox.
    pub fn run_command_captured_sandboxed(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<CommandOutput, GuardError> {
        self.run_command_captured_inner(program, args, true)
    }

    fn run_command_captured_inner(
        &self,
        program: &str,
        args: &[String],
        sandboxed: bool,
    ) -> Result<CommandOutput, GuardError> {
        let mut command = self.command(program, args, sandboxed)?;
        let output = command
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Ok(CommandOutput {
            status: output.status,
            stdout: redaction::redact(&stdout),
            stderr: redaction::redact(&stderr),
        })
    }

    fn command(
        &self,
        program: &str,
        args: &[String],
        sandboxed: bool,
    ) -> Result<Command, GuardError> {
        if sandboxed {
            crate::sandbox::command(&self.root, program, args).map_err(GuardError::Io)
        } else {
            let mut command = Command::new(program);
            command.args(args);
            Ok(command)
        }
    }
}

pub fn enforce(policy: &Policy, operation: Operation, resource: &str) -> Result<(), GuardError> {
    let decision = policy.decide(operation, resource);
    if decision != Decision::Allow {
        return Err(GuardError::PolicyDenied {
            operation,
            resource: resource.to_owned(),
            decision,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temp_workspace() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("haris-workspace-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn reads_and_writes_files_inside_workspace() {
        let root = temp_workspace();
        let workspace = Workspace::open(&root).unwrap();
        workspace
            .write_file(Path::new("notes.txt"), "safe")
            .unwrap();
        assert_eq!(workspace.read_file(Path::new("notes.txt")).unwrap(), "safe");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn redacts_secrets_from_file_reads() {
        let root = temp_workspace();
        fs::write(root.join("config.env"), "API_TOKEN=abc123").unwrap();
        let workspace = Workspace::open(&root).unwrap();
        let output = workspace.read_file(Path::new("config.env")).unwrap();
        assert!(!output.contains("abc123"));
        assert!(output.contains("[REDACTED]"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_parent_and_absolute_paths() {
        let root = temp_workspace();
        let workspace = Workspace::open(&root).unwrap();
        assert!(workspace.read_file(Path::new("../outside.txt")).is_err());
        assert!(workspace.read_file(Path::new("/etc/passwd")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn policy_gate_fails_closed_for_ask_and_deny() {
        use crate::policy::Policy;
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: review\n    operation: file_read\n    resource: notes.txt\n    decision: ask\n",
        )
        .unwrap();
        assert!(matches!(
            enforce(&policy, Operation::FileRead, "notes.txt"),
            Err(GuardError::PolicyDenied {
                decision: Decision::Ask,
                ..
            })
        ));
        assert!(matches!(
            enforce(&policy, Operation::FileRead, "other.txt"),
            Err(GuardError::PolicyDenied {
                decision: Decision::Deny,
                ..
            })
        ));
    }

    #[test]
    fn policy_gate_allows_only_exact_resources() {
        use crate::policy::Policy;
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: read-note\n    operation: file_read\n    resource: notes.txt\n    decision: allow\n",
        )
        .unwrap();
        assert!(enforce(&policy, Operation::FileRead, "notes.txt").is_ok());
        assert!(enforce(&policy, Operation::FileRead, "notes.txt.bak").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = temp_workspace();
        let outside = temp_workspace();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        assert!(matches!(
            workspace.read_file(Path::new("escape.txt")),
            Err(GuardError::Symlink(_))
        ));
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;
        let root = temp_workspace();
        let outside = temp_workspace();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        symlink(&outside, root.join("linked")).unwrap();
        let workspace = Workspace::open(&root).unwrap();
        assert!(workspace.read_file(Path::new("linked/secret.txt")).is_err());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
}
