//! Optional OS-level process sandboxing.
//!
//! Linux uses Bubblewrap with isolated namespaces, no network namespace
//! connectivity, a read-only system runtime, and a writable workspace.
//! Other platforms fail closed until a reviewed native adapter is available.

use std::{io, path::Path, process::Command};

#[cfg(target_os = "linux")]
use std::{env, fs, path::PathBuf};

/// Build a Bubblewrap command. The caller must authorize before starting it.
pub fn command(workspace: &Path, program: &str, args: &[String]) -> io::Result<Command> {
    #[cfg(target_os = "linux")]
    {
        linux_command(workspace, program, args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (workspace, program, args);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS sandboxing is currently supported only on Linux with Bubblewrap; refusing to run unsandboxed",
        ))
    }
}

#[cfg(target_os = "linux")]
fn linux_command(workspace: &Path, program: &str, args: &[String]) -> io::Result<Command> {
    let workspace = fs::canonicalize(workspace)?;
    let executable = resolve_executable(&workspace, program)?;
    let sandbox_executable = executable
        .strip_prefix(&workspace)
        .map(|relative| PathBuf::from("/workspace").join(relative))
        .unwrap_or_else(|_| executable.clone());

    let mut command = Command::new("bwrap");
    command.args([
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--dir",
        "/usr",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/workspace",
        "--bind",
    ]);
    command.arg(&workspace).arg("/workspace");
    command.args([
        "--chdir",
        "/workspace",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "USER",
        "haris",
        "--setenv",
        "LOGNAME",
        "haris",
        "--",
    ]);
    command.arg(sandbox_executable).args(args);
    Ok(command)
}

#[cfg(target_os = "linux")]
fn resolve_executable(workspace: &Path, program: &str) -> io::Result<PathBuf> {
    let requested = Path::new(program);
    let candidate = if requested.is_absolute() || program.contains('/') {
        if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            workspace.join(requested)
        }
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .map(|directory| directory.join(requested))
            .find(|path| path.is_file())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("sandbox executable not found in PATH: {program}"),
                )
            })?
    };

    let canonical = fs::canonicalize(candidate)?;
    if !canonical.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox target is not a regular file",
        ));
    }
    if !canonical.starts_with(workspace) && !canonical.starts_with("/usr") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox executable must be inside the workspace or /usr",
        ));
    }
    Ok(canonical)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!("haris-sandbox-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn allows_workspace_executable_and_rejects_host_paths() {
        let workspace = temp_dir();
        let executable = workspace.join("agent-tool");
        fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(
            resolve_executable(&workspace, "./agent-tool").unwrap(),
            executable
        );
        assert!(resolve_executable(&workspace, "/etc/passwd").is_err());
        fs::remove_dir_all(workspace).unwrap();
    }

    #[test]
    fn resolves_system_executables_only_under_usr() {
        let workspace = temp_dir();
        if Path::new("/usr/bin/true").exists() {
            assert!(resolve_executable(&workspace, "true")
                .unwrap()
                .starts_with("/usr"));
        }
        fs::remove_dir_all(workspace).unwrap();
    }
}
