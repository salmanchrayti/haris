use std::process::Command;

#[test]
fn placeholder_binary_reports_that_security_controls_are_inactive() {
    let output = Command::new(env!("CARGO_BIN_EXE_haris"))
        .output()
        .expect("the Haris binary should start");

    assert!(output.status.success());
    assert!(output.stdout.is_empty());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No security controls are active yet."),
        "unexpected stderr: {stderr}"
    );
}
