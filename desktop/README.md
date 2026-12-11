# Haris Desktop

This directory contains the initial Tauri 2 desktop shell for Haris.

## Status

The current window is a visual shell only. Its dashboard values are clearly marked as demo data. It does not yet load policies, inspect workspaces, execute commands, request approvals, or read audit logs.

No Tauri plugins, filesystem permissions, shell permissions, network listener, or privileged frontend commands are enabled in this phase.

## Development

Install the Tauri prerequisites for your operating system, then install a Tauri CLI 2.11.x release compatible with the pinned Rust dependencies.

From this directory, run:

```sh
cargo tauri dev
```

Build a desktop bundle with:

```sh
cargo tauri build
```

The Rust package depends on the repository root as the shared `haris` library. The CLI remains a separate binary in the root package.
