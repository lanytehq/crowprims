//! Class-6 negatives: parse and stderr diagnostics must never echo caller
//! input. Each test runs the real binary and inspects its stderr.

use std::path::PathBuf;
use std::process::Command;

fn crowprims() -> Command {
    Command::new(env!("CARGO_BIN_EXE_crowprims"))
}

fn scratch_home(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("crowprims-cli-diag-{}-{}", tag, std::process::id()))
}

#[test]
fn invalid_marker_value_is_not_echoed() {
    let home = scratch_home("marker");
    let output = crowprims()
        .args([
            "search",
            "--home",
            home.to_str().unwrap(),
            "--marker",
            "no-equals-here-s3cr3t",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("s3cr3t"),
        "parse error echoed the marker: {stderr}"
    );
    assert!(
        stderr.contains("crowprims: invalid argument"),
        "expected the static diagnostic: {stderr}"
    );
}

#[test]
fn unknown_harness_value_is_not_echoed() {
    let home = scratch_home("harness");
    let output = crowprims()
        .args([
            "list",
            "--home",
            home.to_str().unwrap(),
            "--harness",
            "bogus-harness-xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("bogus-harness-xyz"),
        "parse error echoed the value: {stderr}"
    );
}

#[test]
fn home_path_is_redacted_from_stderr_warnings() {
    let home = PathBuf::from("/definitely/not/here/sensitive-home-abc123");
    let output = crowprims()
        .args(["list", "--home", home.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("sensitive-home-abc123"),
        "stderr leaked the home path: {stderr}"
    );
    assert!(
        stderr.contains("<home>"),
        "expected the redacted home placeholder: {stderr}"
    );
}

#[test]
fn marker_value_is_absent_from_search_output() {
    let home = scratch_home("search");
    let output = crowprims()
        .args([
            "search",
            "--home",
            home.to_str().unwrap(),
            "--marker",
            "role=supersecret-marker-xyz",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stderr.contains("supersecret-marker-xyz"),
        "stderr echoed the marker value: {stderr}"
    );
    assert!(
        !stdout.contains("supersecret-marker-xyz"),
        "stdout echoed the marker value: {stdout}"
    );
}

#[test]
fn cwd_value_is_absent_from_stderr() {
    let home = scratch_home("cwd");
    let output = crowprims()
        .args([
            "list",
            "--home",
            home.to_str().unwrap(),
            "--cwd",
            "/sensitive/cwd-xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("sensitive/cwd-xyz"),
        "stderr echoed the cwd: {stderr}"
    );
}

#[test]
fn session_id_is_absent_from_stderr() {
    let home = scratch_home("get");
    let output = crowprims()
        .args([
            "get",
            "codex",
            "secret-session-xyz",
            "--home",
            home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("secret-session-xyz"),
        "stderr echoed the session id: {stderr}"
    );
}

#[test]
fn help_still_works_without_echoing_anything() {
    let output = crowprims().arg("--help").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage"), "expected usage text: {stdout}");
}

#[test]
fn unrepresentable_since_hours_fail_closed_on_the_binary() {
    let home = scratch_home("hours");
    // u64::MAX (integer overflow), 1e19 (hours-to-seconds overflow),
    // 200M hours (calendar underflow past year -9999).
    for value in ["18446744073709551615", "10000000000000000000", "200000000"] {
        let output = crowprims()
            .args([
                "list",
                "--home",
                home.to_str().unwrap(),
                "--since-hours",
                value,
            ])
            .output()
            .unwrap();
        assert_ne!(
            output.status.code(),
            Some(0),
            "unrepresentable bound must never report a census: {value}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.to_lowercase().contains("panick"),
            "bound panicked: {value}: {stderr}"
        );
        assert!(
            stderr.contains("--since-hours is too large"),
            "expected the static closed error: {stderr}"
        );
        assert!(
            !stderr.contains(value),
            "stderr dumped the huge bound: {stderr}"
        );
    }
}

#[test]
fn ordinary_since_hours_still_work_on_the_binary() {
    let home = scratch_home("hours-ok");
    for value in ["0", "1", "168"] {
        let output = crowprims()
            .args([
                "list",
                "--home",
                home.to_str().unwrap(),
                "--since-hours",
                value,
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "ordinary bound must keep working: {value}"
        );
    }
}
