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
#[allow(clippy::too_many_lines)]
fn bare_invocation_displays_help_overview_while_parse_errors_never_echo_inputs() {
    let bare = crowprims().output().unwrap();
    assert_eq!(bare.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bare.stdout),
        String::from_utf8_lossy(&bare.stderr)
    );
    let expected_usage = format!("Usage: crowprims{} <COMMAND>", std::env::consts::EXE_SUFFIX);
    assert!(
        combined.contains(&expected_usage),
        "bare crowprims must display command usage overview: {combined}"
    );
    assert!(
        combined.contains("--help") && combined.contains("--version"),
        "bare crowprims must document --help and --version: {combined}"
    );
    assert!(
        !combined.contains("crowprims: invalid argument"),
        "bare crowprims must not emit generic invalid-argument failure: {combined}"
    );

    for (args, secret) in [
        (vec!["--unknown-secret-flag-991"], "unknown-secret-flag-991"),
        (
            vec!["search-text", "--liveness", "secret-bad-enum-882"],
            "secret-bad-enum-882",
        ),
        (
            vec!["search-text", "--source-root", "secret-no-equals-773"],
            "secret-no-equals-773",
        ),
        (
            vec![
                "search-text",
                "--source-root",
                "secret-bad-harness-664=/tmp/secret-root-path-664",
            ],
            "secret-bad-harness-664",
        ),
        (
            vec![
                "search-text",
                "--home",
                "/tmp/secret-home-conflict-555",
                "--source-root",
                "agy=/tmp/secret-root-conflict-555",
            ],
            "secret-root-conflict-555",
        ),
        (
            vec!["list", "--source-root", "agy=/tmp/secret-list-root-444"],
            "secret-list-root-444",
        ),
        (
            vec![
                "get",
                "agy",
                "00000000-0000-4000-8000-000000000001",
                "--source-root",
                "agy=/tmp/secret-get-root-333",
            ],
            "secret-get-root-333",
        ),
        (
            vec![
                "search",
                "--source-root",
                "agy=/tmp/secret-search-root-222",
                "--marker",
                "role=dev",
            ],
            "secret-search-root-222",
        ),
        (
            vec!["get", "agy", "--home", "/tmp/secret-missing-pos-111"],
            "secret-missing-pos-111",
        ),
        (
            vec![
                "transcript",
                "--source-root",
                "/tmp/secret-missing-transcript-pos-112",
            ],
            "secret-missing-transcript-pos-112",
        ),
        (
            vec!["help", "secret-unknown-subcmd-113"],
            "secret-unknown-subcmd-113",
        ),
    ] {
        let out = crowprims().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.is_empty(),
            "unexpected stdout for {args:?}: {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "parse error leaked caller input {secret:?}: {stderr}"
        );
        assert!(
            stderr.contains("crowprims: invalid argument"),
            "expected static invalid-argument diagnostic for {args:?}: {stderr}"
        );
    }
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
