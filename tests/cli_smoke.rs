use std::{fs, process::Command};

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
