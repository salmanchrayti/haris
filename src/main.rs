//! Haris command-line application.

pub mod audit;
pub mod policy;
pub mod sha256;
pub mod snapshots;
pub mod workspace;

use std::{io::Write, path::PathBuf};

use audit::AuditLog;
use clap::{Parser, Subcommand};
use policy::{Operation, Policy};
use snapshots::{create as create_snapshot, rollback as rollback_snapshot};
use workspace::{enforce, Workspace};

#[derive(Debug, Parser)]
#[command(
    name = "haris",
    version,
    about = "A security guard for AI coding agents"
)]
struct Cli {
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
        /// Snapshot directory (defaults to a sibling .haris-snapshots directory).
        #[arg(long)]
        snapshot_store: Option<PathBuf>,
        /// Executable followed by its arguments. Separate with --.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommands {
    /// Save the current workspace as a named session snapshot.
    Create {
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
    /// Verify the audit log hash chain.
    Verify { log: PathBuf },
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
            LogCommands::Verify { log } => {
                let result = AuditLog::verify(&log)?;
                println!(
                    "Audit log is valid: {} record(s). Chain head: {}",
                    result.records, result.final_hash
                );
            }
        },
        Commands::Snapshot { command } => match command {
            SnapshotCommands::Create {
                workspace,
                store,
                session,
            } => {
                let result = create_snapshot(&workspace, &store, &session)?;
                println!(
                    "Snapshot '{}' created: {} file(s), {} director(y/ies)",
                    result.session, result.files, result.directories
                );
            }
        },
        Commands::Rollback {
            workspace,
            store,
            session,
        } => {
            let result = rollback_snapshot(&workspace, &store, &session)?;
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
                enforce(&policy, Operation::FileRead, &path.to_string_lossy())?;
                let workspace = Workspace::open(&workspace)?;
                print!("{}", workspace.read_file(&path)?);
            }
            FileCommands::Write {
                policy,
                workspace,
                path,
                contents,
            } => {
                let policy = Policy::from_path(&policy)?;
                enforce(&policy, Operation::FileWrite, &path.to_string_lossy())?;
                let workspace = Workspace::open(&workspace)?;
                workspace.write_file(&path, &contents)?;
                println!("Wrote {}", path.display());
            }
        },
        Commands::Run {
            policy,
            workspace,
            snapshot_store,
            command,
        } => {
            let (program, args) = command.split_first().ok_or("missing executable")?;
            let policy = Policy::from_path(&policy)?;
            let workspace = Workspace::open(&workspace)?;
            enforce(&policy, Operation::Command, program)?;
            let default_store = workspace
                .root()
                .parent()
                .ok_or("workspace directory must have a parent for automatic snapshots")?
                .join(".haris-snapshots");
            let store = snapshot_store.unwrap_or(default_store);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let session = format!("run-{}-{timestamp}", std::process::id());
            let snapshot = create_snapshot(workspace.root(), &store, &session)?;
            println!(
                "Created pre-run snapshot '{}': {} file(s)",
                snapshot.session, snapshot.files
            );
            let status = workspace.run_command(&policy, program, args)?;
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
            std::io::stdout().flush()?;
        }
    }
    Ok(())
}
