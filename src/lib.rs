//! Haris security engine shared by the CLI, MCP server, and desktop application.
//!
//! This crate exposes the existing policy and guarded-operation modules so
//! multiple frontends can share the same enforcement implementation.

pub mod approval;
pub mod audit;
pub mod mcp;
pub mod policy;
pub mod redaction;
pub mod sandbox;
pub mod sha256;
pub mod snapshots;
pub mod workspace;
