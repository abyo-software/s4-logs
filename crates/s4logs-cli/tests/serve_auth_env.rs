//! Process-level checks of `s4logs serve` startup auth validation driven by
//! the real `S4LOGS_AUTH_*` environment (clap env fallbacks), not flags.
//! Every case must exit 2 (usage error) before any AWS setup or bind.

use std::process::Command;

fn serve(envs: &[(&str, &str)], args: &[&str]) -> (Option<i32>, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_s4logs"));
    cmd.arg("serve")
        .args(["--bucket", "b", "--account", "123456789012"])
        .args(args);
    for var in [
        "S4LOGS_AUTH_ACCESS_KEY",
        "S4LOGS_AUTH_SECRET",
        "S4LOGS_AUTH_KEYRING",
    ] {
        cmd.env_remove(var);
    }
    cmd.envs(envs.iter().copied());
    let out = cmd.output().expect("spawn s4logs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn no_credentials_on_wildcard_bind_exits_2() {
    let (code, err) = serve(&[], &["--listen", "0.0.0.0:0"]);
    assert_eq!(code, Some(2), "stderr: {err}");
    assert!(err.contains("--insecure-allow-unauthenticated"), "{err}");
}

#[test]
fn env_credentials_with_explicit_auth_mode_none_exits_2() {
    let (code, err) = serve(
        &[
            ("S4LOGS_AUTH_ACCESS_KEY", "AK"),
            ("S4LOGS_AUTH_SECRET", "sk"),
        ],
        &["--auth-mode", "none"],
    );
    assert_eq!(code, Some(2), "stderr: {err}");
}

#[test]
fn empty_env_credentials_exit_2() {
    let (code, err) = serve(
        &[("S4LOGS_AUTH_ACCESS_KEY", ""), ("S4LOGS_AUTH_SECRET", "")],
        &["--listen", "0.0.0.0:0"],
    );
    assert_eq!(code, Some(2), "stderr: {err}");
    // Must fail on the empty credential itself, not on the exposure guard.
    assert!(err.contains("must not be empty"), "stderr: {err}");
}

#[test]
fn half_env_key_pair_exits_2() {
    let (code, err) = serve(&[("S4LOGS_AUTH_ACCESS_KEY", "AK")], &[]);
    assert_eq!(code, Some(2), "stderr: {err}");
}

#[test]
fn env_keyring_mixed_with_env_pair_exits_2() {
    let (code, err) = serve(
        &[
            ("S4LOGS_AUTH_KEYRING", "/nonexistent/keys.toml"),
            ("S4LOGS_AUTH_ACCESS_KEY", "AK"),
            ("S4LOGS_AUTH_SECRET", "sk"),
        ],
        &[],
    );
    assert_eq!(code, Some(2), "stderr: {err}");
}

#[test]
fn insecure_opt_in_with_env_credentials_exits_2() {
    let (code, err) = serve(
        &[
            ("S4LOGS_AUTH_ACCESS_KEY", "AK"),
            ("S4LOGS_AUTH_SECRET", "sk"),
        ],
        &["--listen", "0.0.0.0:0", "--insecure-allow-unauthenticated"],
    );
    assert_eq!(code, Some(2), "stderr: {err}");
}
