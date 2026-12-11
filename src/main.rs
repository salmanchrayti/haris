//! Haris command-line application.
//!
//! Phase 1 validates policy documents and evaluates exact-match rules.
//! It does not execute or restrict file, process, or network operations.

pub mod policy;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use policy::Policy;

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
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Parse and validate a policy without executing any operation.
    Check {
        /// Path to the YAML policy file.
        policy_file: PathBuf,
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
    }
    Ok(())
}
