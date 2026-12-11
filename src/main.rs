//! Haris command-line application.

pub mod policy;
pub mod workspace;

use std::{io::Write, path::PathBuf};

use clap::{Parser, Subcommand};
use policy::{Operation, Policy};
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
    /// Run one executable (without shell parsing) after a policy check.
    Run {
        /// YAML policy file.
        #[arg(long)]
        policy: PathBuf,
        /// Workspace directory used as the child's current directory.
        #[arg(long)]
        workspace: PathBuf,
        /// Executable followed by its arguments. Separate with --.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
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
        Commands::File { command } => match command {
            FileCommands::Read {\n                policy,\n                workspace,\n                path,\n            } => {
                let policy = Policy::from_path(&policy)?;
                enforce(&policy, Operation::FileRead, &path.to_string_lossy())?;
                let workspace = Workspace::open(&workspace)?;
                print!("{}", workspace.read_file(&path)?);
            }
            FileCommands::Write {\n                policy,\n                workspace,\n                path,\n                contents,\n            } => {
                let policy = Policy::from_path(&policy)?;
                enforce(&policy, Operation::FileWrite, &path.to_string_lossy())?;
                let workspace = Workspace::open(&workspace)?;
                workspace.write_file(&path, &contents)?;
                println!("Wrote {}", path.display());
            }
        },
        Commands::Run {\n            policy,\n            workspace,\n            command,\n        } => {
            let (program, args) = command.split_first().ok_or("missing executable")?;
            let policy = Policy::from_path(&policy)?;
            let workspace = Workspace::open(&workspace)?;
            let status = workspace.run_command(&policy, program, args)?;
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
            std::io::stdout().flush()?;
        }
    }
    Ok(())
}
