use std::{
    io::Write,
    process::{Command, Stdio},
};
fn call(args: &[&str], input: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.success(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}
#[test]
fn status() {
    let (ok, s, _) = call(&["--json", "status"], "");
    assert!(ok && s.contains("\"host_mutation\":false"));
}
#[test]
fn doctor() {
    let (ok, s, _) = call(&["--json", "doctor"], "");
    assert!(ok && s.contains("fixed_path_metadata_only"));
}
#[test]
fn capabilities() {
    let (ok, s, _) = call(&["--json", "capabilities"], "");
    assert!(ok && s.contains("credential_issuance"));
}
#[test]
fn no_secret_echo() {
    let (ok, s, e) = call(
        &["--json", "audit", "ssh-config"],
        "passwordauthentication private-secret",
    );
    assert!(ok && !s.contains("private-secret") && !e.contains("private-secret"));
}
#[test]
fn no_apply() {
    assert!(!call(&["migrate", "--apply"], "").0);
}
#[test]
fn dry_run_always_not_authorized() {
    let (ok, s, _) = call(&["--json", "migrate", "--dry-run"], "");
    assert!(
        ok && s.contains("\"authorized\":false") && s.contains("blocked_insufficient_evidence")
    );
}
#[test]
fn invalid_arg_redaction() {
    let (ok, s, e) = call(&["private-secret"], "");
    assert!(!ok && !s.contains("private-secret") && !e.contains("private-secret"));
}

#[cfg(unix)]
#[test]
fn invalid_utf8_argument_is_redacted() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let result = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .arg(OsString::from_vec(vec![255, 65, 66]))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(
        String::from_utf8(result.stderr).unwrap(),
        "Invalid argument encoding. See --help.\n"
    );
}
