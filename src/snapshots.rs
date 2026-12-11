//! Workspace snapshots and verified rollback.
//!
//! Snapshots are stored outside the workspace. Symbolic links and special
//! files are rejected. Rollback validates every saved file before replacing
//! the workspace directory.

use std::{
    collections::HashSet,
    fs, io,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::sha256;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    session: String,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    kind: EntryKind,
    sha256: Option<String>,
    readonly: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum EntryKind {
    Directory,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub session: String,
    pub files: usize,
    pub directories: usize,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn unique_name(prefix: &str) -> String {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{time}-{id}", std::process::id())
}

fn validate_session(session: &str) -> io::Result<()> {
    if session.is_empty()
        || session == "."
        || session == ".."
        || !session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(invalid(
            "session ID must contain only ASCII letters, digits, '-' or '_'",
        ));
    }
    Ok(())
}

fn normalized_relative(path: &Path) -> io::Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let value = part
                    .to_str()
                    .ok_or_else(|| invalid("workspace contains a non-UTF-8 path"))?;
                if value.contains('/') || value.contains('\\') {
                    return Err(invalid("workspace path contains a non-portable separator"));
                }
                parts.push(value);
            }
            _ => return Err(invalid("snapshot path is not workspace-relative")),
        }
    }
    if parts.is_empty() {
        return Err(invalid("empty snapshot path"));
    }
    Ok(parts.join("/"))
}

fn manifest_path(root: &Path, relative: &str) -> io::Result<PathBuf> {
    if relative.is_empty() || relative.contains('\\') {
        return Err(invalid("invalid path in snapshot manifest"));
    }
    let mut result = root.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(invalid("invalid path component in snapshot manifest"));
        }
        result.push(part);
    }
    Ok(result)
}

fn ensure_store_outside_workspace(store: &Path, workspace: &Path) -> io::Result<PathBuf> {
    let parent = store
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)?;
    let name = store
        .file_name()
        .ok_or_else(|| invalid("snapshot store must name a directory"))?;
    let candidate = parent.join(name);
    if candidate.starts_with(workspace) {
        return Err(invalid("snapshot store must be outside the workspace"));
    }
    fs::create_dir_all(&candidate)?;
    let canonical = fs::canonicalize(candidate)?;
    if canonical.starts_with(workspace) {
        return Err(invalid("snapshot store resolves inside the workspace"));
    }
    Ok(canonical)
}

fn collect_and_copy(
    workspace: &Path,
    current: &Path,
    data_root: &Path,
    entries: &mut Vec<Entry>,
) -> io::Result<()> {
    let mut children = fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|entry| entry.file_name());

    for child in children {
        let source = child.path();
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(format!(
                "symbolic links are not supported in snapshots: {}",
                source.display()
            )));
        }
        let relative = source
            .strip_prefix(workspace)
            .map_err(|_| invalid("workspace traversal while creating snapshot"))?;
        let relative = normalized_relative(relative)?;
        let destination = manifest_path(data_root, &relative)?;

        if metadata.is_dir() {
            fs::create_dir_all(&destination)?;
            entries.push(Entry {
                path: relative,
                kind: EntryKind::Directory,
                sha256: None,
                readonly: metadata.permissions().readonly(),
            });
            collect_and_copy(workspace, &source, data_root, entries)?;
        } else if metadata.is_file() {
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = fs::read(&source)?;
            fs::write(&destination, &bytes)?;
            fs::set_permissions(&destination, metadata.permissions())?;
            entries.push(Entry {
                path: relative,
                kind: EntryKind::File,
                sha256: Some(sha256::hex(&sha256::digest(&bytes))),
                readonly: metadata.permissions().readonly(),
            });
        } else {
            return Err(invalid(format!(
                "special filesystem entries are not supported: {}",
                source.display()
            )));
        }
    }
    Ok(())
}

pub fn create(workspace: &Path, store: &Path, session: &str) -> io::Result<SnapshotInfo> {
    validate_session(session)?;
    let workspace = fs::canonicalize(workspace)?;
    if !workspace.is_dir() {
        return Err(invalid("workspace must be a directory"));
    }
    let store = ensure_store_outside_workspace(store, &workspace)?;
    let final_dir = store.join(session);
    if final_dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("snapshot session already exists: {session}"),
        ));
    }

    let temporary = store.join(unique_name(".haris-snapshot-tmp"));
    fs::create_dir(&temporary)?;
    let result = (|| {
        let data_root = temporary.join("data");
        fs::create_dir(&data_root)?;
        let mut entries = Vec::new();
        collect_and_copy(&workspace, &workspace, &data_root, &mut entries)?;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let manifest = Manifest {
            version: 1,
            session: session.to_owned(),
            entries,
        };
        let serialized = serde_yaml_ng::to_string(&manifest)
            .map_err(|error| invalid(format!("could not serialize snapshot manifest: {error}")))?;
        fs::write(temporary.join("manifest.yml"), serialized)?;
        fs::rename(&temporary, &final_dir)?;
        Ok(info(&manifest))
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&temporary);
    }
    result
}

fn info(manifest: &Manifest) -> SnapshotInfo {
    SnapshotInfo {
        session: manifest.session.clone(),
        files: manifest
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .count(),
        directories: manifest
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Directory)
            .count(),
    }
}

fn checked_snapshot_path(data_root: &Path, relative: &str) -> io::Result<PathBuf> {
    let target = manifest_path(data_root, relative)?;
    let mut current = data_root.to_path_buf();
    let root_metadata = fs::symlink_metadata(&current)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err(invalid("snapshot data root must be a real directory"));
    }
    for part in relative.split('/') {
        current.push(part);
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("snapshot data contains a symbolic link"));
        }
    }
    Ok(target)
}

fn read_and_verify(store: &Path, session: &str) -> io::Result<(Manifest, PathBuf)> {
    validate_session(session)?;
    let snapshot = store.join(session);
    let metadata = fs::symlink_metadata(&snapshot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid("snapshot path must be a real directory"));
    }
    let manifest_path = snapshot.join("manifest.yml");
    if fs::symlink_metadata(&manifest_path)?
        .file_type()
        .is_symlink()
    {
        return Err(invalid("snapshot manifest must not be a symbolic link"));
    }
    let manifest_text = fs::read_to_string(manifest_path)?;
    let manifest: Manifest = serde_yaml_ng::from_str(&manifest_text)
        .map_err(|error| invalid(format!("invalid snapshot manifest: {error}")))?;
    if manifest.version != 1 || manifest.session != session {
        return Err(invalid(
            "snapshot manifest version or session does not match",
        ));
    }

    let data_root = snapshot.join("data");
    let data_metadata = fs::symlink_metadata(&data_root)?;
    if data_metadata.file_type().is_symlink() || !data_metadata.is_dir() {
        return Err(invalid("snapshot data root must be a real directory"));
    }
    let mut seen = HashSet::new();
    for entry in &manifest.entries {
        if !seen.insert(entry.path.clone()) {
            return Err(invalid("duplicate path in snapshot manifest"));
        }
        let path = checked_snapshot_path(&data_root, &entry.path)?;
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("snapshot data contains a symbolic link"));
        }
        match entry.kind {
            EntryKind::Directory if metadata.is_dir() && entry.sha256.is_none() => {}
            EntryKind::File if metadata.is_file() => {
                let bytes = fs::read(&path)?;
                let actual = sha256::hex(&sha256::digest(&bytes));
                if entry.sha256.as_deref() != Some(actual.as_str()) {
                    return Err(invalid(format!(
                        "snapshot file hash mismatch: {}",
                        entry.path
                    )));
                }
            }
            _ => {
                return Err(invalid(format!(
                    "snapshot entry type mismatch: {}",
                    entry.path
                )));
            }
        }
    }
    Ok((manifest, data_root))
}

fn copy_verified_tree(manifest: &Manifest, data_root: &Path, destination: &Path) -> io::Result<()> {
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Directory)
    {
        fs::create_dir_all(manifest_path(destination, &entry.path)?)?;
    }
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::File)
    {
        let source = checked_snapshot_path(data_root, &entry.path)?;
        let target = manifest_path(destination, &entry.path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, &target)?;
        let copied = fs::read(&target)?;
        let copied_hash = sha256::hex(&sha256::digest(&copied));
        if entry.sha256.as_deref() != Some(copied_hash.as_str()) {
            return Err(invalid(format!(
                "snapshot file changed while being restored: {}",
                entry.path
            )));
        }
        let mut permissions = fs::metadata(&target)?.permissions();
        permissions.set_readonly(entry.readonly);
        fs::set_permissions(target, permissions)?;
    }
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Directory)
    {
        let target = manifest_path(destination, &entry.path)?;
        let mut permissions = fs::metadata(&target)?.permissions();
        permissions.set_readonly(entry.readonly);
        fs::set_permissions(target, permissions)?;
    }
    Ok(())
}

/// Restore a verified snapshot. The live workspace is renamed to a sibling
/// backup first; if installing the staged tree fails, the backup is restored.
pub fn rollback(workspace: &Path, store: &Path, session: &str) -> io::Result<SnapshotInfo> {
    let workspace = fs::canonicalize(workspace)?;
    if !workspace.is_dir() {
        return Err(invalid("workspace must be a directory"));
    }
    let store = fs::canonicalize(store)?;
    if store.starts_with(&workspace) {
        return Err(invalid("snapshot store must be outside the workspace"));
    }
    let (manifest, data_root) = read_and_verify(&store, session)?;
    let parent = workspace
        .parent()
        .ok_or_else(|| invalid("workspace has no parent directory"))?;
    let stage = parent.join(unique_name(".haris-restore-stage"));
    let backup = parent.join(unique_name(".haris-restore-backup"));

    fs::create_dir(&stage)?;
    if let Err(error) = copy_verified_tree(&manifest, &data_root, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(error);
    }

    if let Err(error) = fs::rename(&workspace, &backup) {
        let _ = fs::remove_dir_all(&stage);
        return Err(error);
    }
    if let Err(error) = fs::rename(&stage, &workspace) {
        let restore_error = fs::rename(&backup, &workspace).err();
        let _ = fs::remove_dir_all(&stage);
        return Err(match restore_error {
            Some(restore_error) => invalid(format!(
                "installing snapshot failed ({error}); restoring original workspace also failed ({restore_error}); original data remains at {}",
                backup.display()
            )),
            None => error,
        });
    }

    fs::remove_dir_all(&backup)?;
    Ok(info(&manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(unique_name(label));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn rollback_restores_files_and_removes_new_files() {
        let parent = temp_dir("haris-snapshot-test");
        let workspace = parent.join("workspace");
        let store = parent.join("snapshots");
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("note.txt"), "before").unwrap();
        create(&workspace, &store, "session-1").unwrap();

        fs::write(workspace.join("note.txt"), "after").unwrap();
        fs::write(workspace.join("new.txt"), "new").unwrap();
        let result = rollback(&workspace, &store, "session-1").unwrap();

        assert_eq!(
            fs::read_to_string(workspace.join("note.txt")).unwrap(),
            "before"
        );
        assert!(!workspace.join("new.txt").exists());
        assert_eq!(result.files, 1);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn rejects_tampered_snapshot_before_touching_workspace() {
        let parent = temp_dir("haris-snapshot-tamper");
        let workspace = parent.join("workspace");
        let store = parent.join("snapshots");
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("note.txt"), "original").unwrap();
        create(&workspace, &store, "session-2").unwrap();
        fs::write(store.join("session-2/data/note.txt"), "tampered").unwrap();

        assert!(rollback(&workspace, &store, "session-2").is_err());
        assert_eq!(
            fs::read_to_string(workspace.join("note.txt")).unwrap(),
            "original"
        );
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn rejects_snapshot_store_inside_workspace() {
        let parent = temp_dir("haris-snapshot-location");
        let workspace = parent.join("workspace");
        fs::create_dir(&workspace).unwrap();
        assert!(create(&workspace, &workspace.join(".haris"), "session-3").is_err());
        fs::remove_dir_all(parent).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_in_workspace() {
        use std::os::unix::fs::symlink;
        let parent = temp_dir("haris-snapshot-symlink");
        let workspace = parent.join("workspace");
        let outside = parent.join("outside");
        let store = parent.join("snapshots");
        fs::create_dir(&workspace).unwrap();
        fs::write(&outside, "outside").unwrap();
        symlink(&outside, workspace.join("link")).unwrap();
        assert!(create(&workspace, &store, "session-4").is_err());
        fs::remove_dir_all(parent).unwrap();
    }
}
