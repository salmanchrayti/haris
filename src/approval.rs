//! Human approval interface for policy decisions marked `ask`.
//!
//! The dependency-free terminal UI intentionally uses line input rather than
//! raw terminal mode so it works in ordinary shells and fails closed on EOF.

use std::{
    collections::HashSet,
    io::{self, BufRead, Write},
};

use crate::policy::{Decision, Operation, Policy};

#[derive(Debug, Default)]
pub struct ApprovalSession {
    remembered: HashSet<(Operation, String)>,
}

impl ApprovalSession {
    /// Remember an exact operation/resource pair for this process session.
    pub fn remember(&mut self, operation: Operation, resource: &str) {
        self.remembered.insert((operation, resource.to_owned()));
    }

    pub fn is_remembered(&self, operation: Operation, resource: &str) -> bool {
        self.remembered.contains(&(operation, resource.to_owned()))
    }

    fn contains(&self, operation: Operation, resource: &str) -> bool {
        self.is_remembered(operation, resource)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    AllowAndRemember,
    Deny,
}

#[derive(Debug)]
pub enum ApprovalError {
    Io(io::Error),
    ApprovalRequired {
        operation: Operation,
        resource: String,
    },
    Denied {
        operation: Operation,
        resource: String,
    },
}

impl From<io::Error> for ApprovalError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "approval input failed: {error}"),
            Self::ApprovalRequired { operation, resource } => write!(
                f,
                "explicit human approval is required for {operation:?} {resource:?}"
            ),
            Self::Denied {
                operation,
                resource,
            } => write!(f, "human approval denied for {operation:?} {resource:?}"),
        }
    }
}

impl std::error::Error for ApprovalError {}

/// Enforce allow/deny directly and ask a human for rules marked `ask`.
/// "Remember for session" applies only to the exact operation/resource pair.
pub fn authorize(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    session: &mut ApprovalSession,
) -> Result<(), ApprovalError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    authorize_with_io(
        policy,
        operation,
        resource,
        session,
        &mut stdin.lock(),
        &mut stdout.lock(),
    )
}

/// Apply an explicit decision supplied by a trusted frontend.
///
/// This API never treats a missing decision as consent. The policy is
/// evaluated again at the time of the call, and a policy-level deny cannot be
/// overridden by a human approval. Remembered decisions remain scoped to the
/// exact operation/resource pair and current process session.
pub fn authorize_with_decision(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    session: &mut ApprovalSession,
    approval: Option<ApprovalDecision>,
) -> Result<(), ApprovalError> {
    match policy.decide(operation, resource) {
        Decision::Allow => Ok(()),
        Decision::Deny => Err(ApprovalError::Denied {
            operation,
            resource: resource.to_owned(),
        }),
        Decision::Ask if session.contains(operation, resource) => Ok(()),
        Decision::Ask => match approval {
            Some(ApprovalDecision::AllowOnce) => Ok(()),
            Some(ApprovalDecision::AllowAndRemember) => {
                session.remember(operation, resource);
                Ok(())
            }
            Some(ApprovalDecision::Deny) => Err(ApprovalError::Denied {
                operation,
                resource: resource.to_owned(),
            }),
            None => Err(ApprovalError::ApprovalRequired {
                operation,
                resource: resource.to_owned(),
            }),
        },
    }
}

pub fn command_resource(program: &str, arguments: &[String]) -> String {
    if arguments.is_empty() {
        program.to_owned()
    } else {
        format!(
            "{} {}",
            program,
            arguments
                .iter()
                .map(|arg| format!("{arg:?}"))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
}

pub fn authorize_command(
    policy: &Policy,
    program: &str,
    arguments: &[String],
    session: &mut ApprovalSession,
) -> Result<(), ApprovalError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    authorize_command_with_io(
        policy,
        program,
        arguments,
        session,
        &mut stdin.lock(),
        &mut stdout.lock(),
    )
}

pub fn authorize_command_with_io<R: BufRead + ?Sized, W: Write + ?Sized>(
    policy: &Policy,
    program: &str,
    arguments: &[String],
    session: &mut ApprovalSession,
    input: &mut R,
    output: &mut W,
) -> Result<(), ApprovalError> {
    let resource = command_resource(program, arguments);
    authorize_decision_with_io(
        policy.decide_command(program, arguments),
        Operation::Command,
        &resource,
        session,
        input,
        output,
    )
}

/// Authorize using caller-provided streams. MCP stdio servers use a separate
/// terminal device for approval so protocol messages remain on stdin/stdout.
pub fn authorize_with_io<R: BufRead, W: Write>(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    session: &mut ApprovalSession,
    input: &mut R,
    output: &mut W,
) -> Result<(), ApprovalError> {
    authorize_decision_with_io(
        policy.decide(operation, resource),
        operation,
        resource,
        session,
        input,
        output,
    )
}

fn authorize_decision_with_io<R: BufRead + ?Sized, W: Write + ?Sized>(
    decision: Decision,
    operation: Operation,
    resource: &str,
    session: &mut ApprovalSession,
    input: &mut R,
    output: &mut W,
) -> Result<(), ApprovalError> {
    match decision {
        Decision::Allow => Ok(()),
        Decision::Deny => Err(ApprovalError::Denied {
            operation,
            resource: resource.to_owned(),
        }),
        Decision::Ask if session.contains(operation, resource) => Ok(()),
        Decision::Ask => prompt(operation, resource, session, input, output),
    }
}

fn prompt<R: BufRead + ?Sized, W: Write + ?Sized>(
    operation: Operation,
    resource: &str,
    session: &mut ApprovalSession,
    input: &mut R,
    stdout: &mut W,
) -> Result<(), ApprovalError> {
    writeln!(stdout)?;
    writeln!(stdout, "┌──────────────────────────────────────────────┐")?;
    writeln!(stdout, "│              HARIS APPROVAL                  │")?;
    writeln!(stdout, "├──────────────────────────────────────────────┤")?;
    writeln!(stdout, "│ Operation : {operation:?}")?;
    writeln!(stdout, "│ Resource  : {resource}")?;
    writeln!(stdout, "├──────────────────────────────────────────────┤")?;
    writeln!(stdout, "│ [a] Allow once                               │")?;
    writeln!(stdout, "│ [s] Allow and remember for this session      │")?;
    writeln!(stdout, "│ [d] Deny (default)                           │")?;
    writeln!(stdout, "└──────────────────────────────────────────────┘")?;
    write!(stdout, "Your choice [d]: ")?;
    stdout.flush()?;

    let mut choice = String::new();
    input.read_line(&mut choice).map_err(ApprovalError::Io)?;

    match choice.trim().to_ascii_lowercase().as_str() {
        "a" => Ok(()),
        "s" => {
            session.remember(operation, resource);
            Ok(())
        }
        _ => Err(ApprovalError::Denied {
            operation,
            resource: resource.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask_policy() -> Policy {
        Policy::parse(
            "version: 1\nrules:\n  - name: ask-command\n    operation: command\n    resource: git\n    decision: ask\n",
        )
        .unwrap()
    }

    #[test]
    fn io_errors_convert_to_approval_errors() {
        let error = io::Error::other("terminal output failed");
        let approval_error = ApprovalError::from(error);
        assert!(matches!(approval_error, ApprovalError::Io(_)));
    }

    #[test]
    fn allow_decision_needs_no_prompt() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: allow-command\n    operation: command\n    resource: git\n    decision: allow\n",
        )
        .unwrap();
        assert!(authorize(
            &policy,
            Operation::Command,
            "git",
            &mut ApprovalSession::default()
        )
        .is_ok());
    }

    #[test]
    fn deny_decision_never_prompts_or_allows() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: deny-command\n    operation: command\n    resource: git\n    decision: deny\n",
        )
        .unwrap();
        assert!(authorize(
            &policy,
            Operation::Command,
            "git",
            &mut ApprovalSession::default()
        )
        .is_err());
    }

    #[test]
    fn remembered_approval_is_scoped_to_exact_target() {
        let policy = ask_policy();
        let mut session = ApprovalSession::default();
        session.remember(Operation::Command, "git");
        assert!(authorize(&policy, Operation::Command, "git", &mut session).is_ok());
        assert!(!session.contains(Operation::Command, "cargo"));
        assert!(!session.contains(Operation::FileRead, "git"));
    }

    #[test]
    fn explicit_api_fails_closed_without_a_human_decision() {
        let policy = ask_policy();
        let result = authorize_with_decision(
            &policy,
            Operation::Command,
            "git",
            &mut ApprovalSession::default(),
            None,
        );
        assert!(matches!(result, Err(ApprovalError::ApprovalRequired { .. })));
    }

    #[test]
    fn explicit_api_accepts_one_time_approval_and_scopes_remembering() {
        let policy = ask_policy();
        let mut session = ApprovalSession::default();
        assert!(authorize_with_decision(
            &policy, Operation::Command, "git", &mut session,
            Some(ApprovalDecision::AllowOnce),
        ).is_ok());
        assert!(!session.is_remembered(Operation::Command, "git"));
        assert!(authorize_with_decision(
            &policy, Operation::Command, "git", &mut session,
            Some(ApprovalDecision::AllowAndRemember),
        ).is_ok());
        assert!(session.is_remembered(Operation::Command, "git"));
        assert!(!session.is_remembered(Operation::Command, "cargo"));
    }

    #[test]
    fn explicit_human_approval_cannot_override_policy_deny() {
        let policy = Policy::parse(
            "version: 1\\nrules:\\n  - name: deny-command\\n    operation: command\\n    resource: git\\n    decision: deny\\n",
        ).unwrap();
        let result = authorize_with_decision(
            &policy,
            Operation::Command,
            "git",
            &mut ApprovalSession::default(),
            Some(ApprovalDecision::AllowOnce),
        );
        assert!(matches!(result, Err(ApprovalError::Denied { .. })));
    }

    #[test]
    fn command_approval_is_bound_to_the_exact_argument_vector() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: allow-status\n    operation: command\n    resource: git\n    arguments: [status]\n    decision: allow\n",
        ).unwrap();
        let status = vec!["status".to_owned()];
        let reset = vec!["reset".to_owned(), "--hard".to_owned()];
        assert!(
            authorize_command(&policy, "git", &status, &mut ApprovalSession::default()).is_ok()
        );
        assert!(
            authorize_command(&policy, "git", &reset, &mut ApprovalSession::default()).is_err()
        );
    }

    #[test]
    fn remembered_approval_does_not_override_deny() {
        let policy = Policy::parse(
            "version: 1\nrules:\n  - name: deny-command\n    operation: command\n    resource: git\n    decision: deny\n",
        )
        .unwrap();
        let mut session = ApprovalSession::default();
        session.remember(Operation::Command, "git");
        assert!(authorize(&policy, Operation::Command, "git", &mut session).is_err());
    }
}
