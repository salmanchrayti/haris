//! Workspace-scoped file access and policy-gated command execution.
//!
//! Path checks reject traversal and symlink components. They are defense in
//! depth, not a race-free OS sandbox: another process able to mutate the
//! workspace concurrently may race these checks. Child processes are not
//! sandboxed by this module.

use std::{
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
};

use crate::policy::{Decision, Operation, Policy};

#[derive(Debug)]
pub enum GuardError {
    Io(std::io::Error),
    InvalidPath(String),
    Symlink(PathBuf),
    OutsideWorkspace(PathBuf),
    NotRegularFile(PathBuf),
    PolicyDenied {\n        operation: Operation,\n        resource: String,\n        decision: Decision,\n    },
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "workspace I/O error: {error}"),
            Self::InvalidPath(path) => write!(f, "invalid workspace-relative path: {path}"),
            Self::Symlink(path) => write!(\n                f,\n                "symbolic links are not allowed in workspace paths: {}",\n                path.display()\n            ),
            Self::OutsideWorkspace(path) => {\n                write!(f, "path escapes the workspace: {}", path.display())\n            }
            Self::NotRegularFile(path) => write!(f, "expected a regular file: {}", path.display()),
            Self::PolicyDenied {\n                operation,\n                resource,\n                decision,\n            } => {
                write!(f, "policy decision for {operation:?} {resource:?} is {decision:?}; only allow is executable")
            }
        }
    }
}

impl std::error::Error for GuardError {}

impl From<std::io::Error> for GuardError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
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

    fn checked_path(\n        &self,\n        relative: &Path,\n        allow_missing_final: bool,\n    ) -> Result<PathBuf, GuardError> {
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
                Err(error)\n                    if error.kind() == std::io::ErrorKind::NotFound\n                        && is_final\n                        && allow_missing_final => {}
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

    pub fn read_file(&self, relative: &Path) -> Result<String, GuardError> {
        let path = self.checked_path(relative, false)?;
        if !path.is_file() {
            return Err(GuardError::NotRegularFile(path));
        }
        Ok(fs::read_to_string(path)?)
    }

    pub fn write_file(&self, relative: &Path, contents: &str) -> Result<(), GuardError> {
        let path = self.checked_path(relative, true)?;
        if path.exists() && !path.is_file() {
            return Err(GuardError::NotRegularFile(path));
        }
        fs::write(path, contents)?;
        Ok(())
    }

    pub fn run_command(
        &self,
        policy: &Policy,
        program: &str,
        args: &[String],
    ) -> Result<std::process::ExitStatus, GuardError> {
        enforce(policy, Operation::Command, program)?;
        Ok(Command::new(program)\n            .args(args)\n            .current_dir(&self.root)\n            .status()?)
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
    use std::{\n        fs,\n        time::{SystemTime, UNIX_EPOCH},\n    };

    fn temp_workspace() -> PathBuf {
        let nonce = SystemTime::now()\n            .duration_since(UNIX_EPOCH)\n            .unwrap()\n            .as_nanos();
        let path = std::env::temp_dir().join(format!("haris-workspace-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn reads_and_writes_files_inside_workspace() {
        let root = temp_workspace();
        let workspace = Workspace::open(&root).unwrap();
        workspace\n            .write_file(Path::new("notes.txt"), "safe")\n            .unwrap();
        assert_eq!(workspace.read_file(Path::new("notes.txt")).unwrap(), "safe");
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
            Err(GuardError::PolicyDenied {\n                decision: Decision::Ask,\n                ..\n            })
        ));
        assert!(matches!(
            enforce(&policy, Operation::FileRead, "other.txt"),
            Err(GuardError::PolicyDenied {\n                decision: Decision::Deny,\n                ..\n            })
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
