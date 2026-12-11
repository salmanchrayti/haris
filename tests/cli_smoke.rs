use std::{\n    fs,\n    io::Write,\n    process::{Command, Stdio},\n};

#[test]
fn policy_check_accepts_valid_policy() {
    let path = std::env::temp_dir().join(format!("haris-policy-{}.yml", std::process::id()));
    fs::write(&path, "version: 1\nrules:\n  - name: read-readme\n    operation: file_read\n    resource: README.md\n    decision: allow\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(["policy", "check"])
        .arg(&path)
        .output()
        .expect("Haris should start");
    let _ = fs::remove_file(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Policy is valid: 1 rule(s)"));
}

#[test]
fn policy_check_rejects_invalid_policy() {
    let path =
        std::env::temp_dir().join(format!("haris-invalid-policy-{}.yml", std::process::id()));
    fs::write(&path, "version: 1\nrules: []\nunknown: true\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(["policy", "check"])
        .arg(&path)
        .output()
        .expect("Haris should start");
    let _ = fs::remove_file(&path);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid policy YAML"));
}


fn ask_policy_file(directory: &std::path::Path) -> std::path::PathBuf {
    let path = directory.join("ask-policy.yml");
    fs::write(
        &path,
        "version: 1\nrules:\n  - name: ask-read\n    operation: file_read\n    resource: secret.txt\n    decision: ask\n",
    )
    .unwrap();
    path
}

#[test]
fn ask_policy_denies_when_input_is_non_interactive() {
    let workspace = std::env::temp_dir().join(format!("haris-ask-deny-{}", std::process::id()));
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("secret.txt"), "must-not-be-shown").unwrap();
    let policy = ask_policy_file(&workspace);
    let output = Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(["file", "read", "--policy"])
        .arg(&policy)
        .arg("--workspace")
        .arg(&workspace)
        .arg("secret.txt")
        .output()
        .expect("Haris should start");
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("must-not-be-shown"));
    let _ = fs::remove_dir_all(workspace);
}

#[test]
fn ask_policy_allows_once_after_explicit_input() {
    let workspace = std::env::temp_dir().join(format!("haris-ask-allow-{}", std::process::id()));
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join("secret.txt"), "approved-content").unwrap();
    let policy = ask_policy_file(&workspace);
    let mut child = Command::new(env!("CARGO_BIN_EXE_haris"))
        .args(["file", "read", "--policy"])
        .arg(&policy)
        .arg("--workspace")
        .arg(&workspace)
        .arg("secret.txt")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Haris should start");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"a\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(\n        output.status.success(),\n        "{}",\n        String::from_utf8_lossy(&output.stderr)\n    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("approved-content"));
    let _ = fs::remove_dir_all(workspace);
}
