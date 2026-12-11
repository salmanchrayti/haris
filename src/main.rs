//! Haris command-line application.

use std::{io::Write, path::PathBuf};

use haris::{
    approval::{authorize, ApprovalSession},
    audit::AuditLog,
    mcp,
    policy::{self, Operation, Policy},
    snapshots::{create as create_snapshot, rollback as rollback_snapshot},
    workspace::Workspace,
};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "haris",
    version,
    about = "A security guard for AI coding agents"
)]
struct Cli {
    /// Append guarded-operation events to this JSONL audit log. When configured, audit failures deny the operation.
    #[arg(long, global = true)]
    audit_log: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a Haris YAML policy file.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Read or write a file through the workspace policy gate.
    File {
        #[command(subcommand)]
        command: FileCommands,
    },
    /// Append and verify tamper-evident JSONL audit records.
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },
    /// Create or restore a verified workspace snapshot.
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommands,
    },
    /// Restore a workspace from a verified snapshot.
    Rollback {
        /// YAML policy file.
        #[arg(long)]
        policy: PathBuf,
        /// Workspace directory to replace.
        #[arg(long)]
        workspace: PathBuf,
        /// Directory containing snapshots.
        #[arg(long)]
        store: PathBuf,
        /// Session identifier to restore.
        session: String,
    },
    /// Run one executable (without shell parsing) after a policy check.
    Run {
        /// YAML policy file.
        #[arg(long)]
        policy: PathBuf,
        /// Workspace directory used as the child's current directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Apply OS-level sandboxing (Linux with Bubblewrap only).
        #[arg(long)]
        sandbox: bool,
        /// Executable followed by its arguments. Separate with --.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Serve guarded read, write, and command tools over MCP stdio.
    Mcp {
        /// YAML policy file used for every MCP request.
        #[arg(long)]
        policy: PathBuf,
        /// Workspace root exposed to MCP tools.
        #[arg(long)]
        workspace: PathBuf,
        /// Sandbox MCP run_command calls (Linux with Bubblewrap only).
        #[arg(long)]
        sandbox: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommands {
    /// Save the current workspace as a named session snapshot.
    Create {
        /// YAML policy file.
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        store: PathBuf,
        session: String,
    },
}

#[derive(Debug, Subcommand)]
enum LogCommands {
    /// Append a record to the audit log.
    Append {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        event: String,
        #[arg(long)]
        details: String,
    },
    /// Verify the audit log hash chain, optionally against a retained checkpoint.
    Verify {
        log: PathBuf,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Create a non-overwriting checkpoint for the current audit-log head.
    Checkpoint {
        log: PathBuf,
        /// Store this file separately from the audit log.
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Parse and validate a policy without executing any operation.
    Check {
        /// Path to the YAML policy file.
        policy_file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommands {
    /// Read a workspace-relative file.
    Read {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        path: PathBuf,
    },
    /// Write text to a workspace-relative file.
    Write {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        path: PathBuf,
        contents: String,
    },
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("haris: {error}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let audit_log = cli.audit_log;
    match cli.command {
        Commands::Policy {
            command: PolicyCommands::Check { policy_file },
        } => {
            let policy = Policy::from_path(&policy_file)?;
            println!(
                "Policy is valid: {} rule(s) loaded from {}",
                policy.rules.len(),
                policy_file.display()
            );
        }
        Commands::Log { command } => match command {
            LogCommands::Append {
                log,
                event,
                details,
            } => {
                let result = AuditLog::append(&log, &event, &details)?;
                println!(
                    "Appended record {}. Chain head: {}",
                    result.records, result.final_hash
                );
            }
            LogCommands::Verify { log, checkpoint } => {
                let result = if let Some(checkpoint) = checkpoint {
                    AuditLog::verify_checkpoint(&log, &checkpoint)?
                } else {
                    AuditLog::verify(&log)?
                };
                println!(
                    "Audit log is valid: {} record(s). Chain head: {}",
                    result.records, result.final_hash
                );
            }
            LogCommands::Checkpoint { log, output } => {
                let result = AuditLog::create_checkpoint(&log, &output)?;
                println!(
                    "Checkpoint created for {} record(s). Chain head: {}. Store the checkpoint independently.",
                    result.records, result.final_hash
                );
            }
        },
        Commands::Snapshot { command } => match command {
            SnapshotCommands::Create {
                policy,
                workspace,
                store,
                session,
            } => {
                let policy = Policy::from_path(&policy)?;
                let workspace = Workspace::open(&workspace)?;
                let resource = workspace.root().to_string_lossy().into_owned();
                let mut approvals = ApprovalSession::default();
                audited_authorize(&policy, Operation::SnapshotCreate, &resource, &mut approvals, audit_log.as_deref())?;
                let result = audited_operation(audit_log.as_deref(), "snapshot.create", &resource, || {
                    create_snapshot(workspace.root(), &store, &session)
                })?;
                println!(
                    "Snapshot '{}' created: {} file(s), {} director(y/ies)",
                    result.session, result.files, result.directories
                );
            }
        },
        Commands::Rollback {
            policy,
            workspace,
            store,
            session,
        } => {
            let policy = Policy::from_path(&policy)?;
            let workspace = Workspace::open(&workspace)?;
            let resource = format!("{}::{session}", workspace.root().display());
            let mut approvals = ApprovalSession::default();
            audited_authorize(&policy, Operation::SnapshotRollback, &resource, &mut approvals, audit_log.as_deref())?;
            let result = audited_operation(audit_log.as_deref(), "snapshot.rollback", &resource, || {
                rollback_snapshot(workspace.root(), &store, &session)
            })?;
            println!(
                "Workspace restored from '{}': {} file(s), {} director(y/ies)",
                result.session, result.files, result.directories
            );
        }
        Commands::File { command } => match command {
            FileCommands::Read {
                policy,
                workspace,
                path,
            } => {
                let policy = Policy::from_path(&policy)?;
                let mut approvals = ApprovalSession::default();
                audited_authorize(
                    &policy,
                    Operation::FileRead,
                    &path.to_string_lossy(),
                    &mut approvals,
                    audit_log.as_deref(),
                )?;
                let workspace = Workspace::open(&workspace)?;
                let contents = audited_operation(
                    audit_log.as_deref(),
                    "file.read",
                    &path.to_string_lossy(),
                    || workspace.read_file(&path),
                )?;
                print!("{contents}");
            }
            FileCommands::Write {
                policy,
                workspace,
                path,
                contents,
            } => {
                let policy = Policy::from_path(&policy)?;
                let mut approvals = ApprovalSession::default();
                audited_authorize(
                    &policy,
                    Operation::FileWrite,
                    &path.to_string_lossy(),
                    &mut approvals,
                    audit_log.as_deref(),
                )?;
                let workspace = Workspace::open(&workspace)?;
                audited_operation(
                    audit_log.as_deref(),
                    "file.write",
                    &path.to_string_lossy(),
                    || workspace.write_file(&path, &contents),
                )?;
                println!("Wrote {}", path.display());
            }
        },
        Commands::Run {
            policy,
            workspace,
            sandbox,
            command,
        } => {
            let (program, args) = command.split_first().ok_or("missing executable")?;
            let policy = Policy::from_path(&policy)?;
            let workspace = Workspace::open(&workspace)?;
            let mut approvals = ApprovalSession::default();
            let status = if let Some(log) = audit_log.as_deref() {
                if sandbox {
                    workspace.run_command_sandboxed_audited(
                        &policy,
                        program,
                        args,
                        &mut approvals,
                        log,
                    )?
                } else {
                    workspace.run_command_audited(&policy, program, args, &mut approvals, log)?
                }
            } else if sandbox {
                workspace.run_command_sandboxed(&policy, program, args, &mut approvals)?
            } else {
                workspace.run_command(&policy, program, args, &mut approvals)?
            };
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
            std::io::stdout().flush()?;
        }
        Commands::Mcp {
            policy,
            workspace,
            sandbox,
        } => {
            mcp::run_server(&policy, &workspace, sandbox, audit_log.as_deref())?;
        }
    }
    Ok(())
}

fn audited_authorize(
    policy: &Policy,
    operation: Operation,
    resource: &str,
    approvals: &mut ApprovalSession,
    audit_log: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let decision = policy.decide(operation, resource);
    AuditLog::record(
        audit_log,
        "policy.decision",
        &format!("operation={operation:?} resource={resource:?} decision={decision:?}"),
    )?;
    match authorize(policy, operation, resource, approvals) {
        Ok(()) => {
            let event = if decision == policy::Decision::Ask {
                "approval.granted"
            } else {
                "authorization.granted"
            };
            AuditLog::record(
                audit_log,
                event,
                &format!("operation={operation:?} resource={resource:?}"),
            )?;
            Ok(())
        }
        Err(error) => {
            let event = if decision == policy::Decision::Ask {
                "approval.denied"
            } else {
                "authorization.denied"
            };
            AuditLog::record(
                audit_log,
                event,
                &format!("operation={operation:?} resource={resource:?}"),
            )?;
            Err(Box::new(error))
        }
    }
}

fn audited_operation<T, E>(
    audit_log: Option<&std::path::Path>,
    event: &str,
    resource: &str,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, Box<dyn std::error::Error>>
where
    E: std::error::Error + 'static,
{
    AuditLog::record(
        audit_log,
        &format!("{event}.started"),
        &format!("resource={resource:?}"),
    )?;
    match operation() {
        Ok(value) => {
            AuditLog::record(
                audit_log,
                &format!("{event}.succeeded"),
                &format!("resource={resource:?}"),
            )?;
            Ok(value)
        }
        Err(error) => {
            AuditLog::record(
                audit_log,
                &format!("{event}.failed"),
                &format!("resource={resource:?} error={error}"),
            )?;
            Err(Box::new(error))
        }
    }
}
