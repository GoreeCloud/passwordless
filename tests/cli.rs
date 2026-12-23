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

#[test]
fn command_discovery_inventory_consistent() {
    let (ok, help, err) = call(&["--help"], "");
    assert!(ok && err.is_empty());
    let (ok, human, err) = call(&["capabilities"], "");
    assert!(ok && err.is_empty());
    let (ok, json, err) = call(&["--json", "capabilities"], "");
    assert!(ok && err.is_empty());
    let list = json.strip_prefix(r#"{"schema":1,"implemented":["#).unwrap()
        .strip_suffix(concat!(r#"],"credential_issuance":false,"fixture_certificate_issuance":true,"host_mutation":false}"#, "\n")).unwrap();
    let commands: Vec<_> = list
        .split(',')
        .map(|s| s.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
        .collect();
    assert_eq!(commands.len(), 75);
    assert!(commands.contains(&"radar authorized-keys"));
    assert!(
        commands.contains(&"ledger continuity DIR AUTH SNAP AUTHORITY_ID PRIOR_HEAD CURRENT_HEAD")
    );
    assert_eq!(
        commands
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        commands.len()
    );
    assert!(commands.iter().all(|c| c
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))));
    assert_eq!(human.lines().collect::<Vec<_>>(), commands);
    let help_commands = help
        .split_once("Commands:\n")
        .unwrap()
        .1
        .split_once("\n\n")
        .unwrap()
        .0;
    assert_eq!(
        help_commands
            .lines()
            .map(|s| s.strip_prefix("  ").unwrap())
            .collect::<Vec<_>>(),
        commands
    );
    assert!(!commands.iter().any(|c| c.contains("--apply")));
}
// A new command must state its trust boundary before it can be merged.
#[test]
fn threat_model_covers_every_command() {
    let model = include_str!("../docs/THREAT-MODEL.md");
    let (_, commands, _) = call(&["capabilities"], "");
    for command in commands.lines() {
        let name: Vec<_> = command
            .split(' ')
            .take_while(|word| !word.bytes().any(|b| b.is_ascii_uppercase()))
            .collect();
        let name = format!("`{}`", name.join(" "));
        assert!(model.contains(&name), "{name} missing from threat model");
    }
}
#[test]
fn json_invalid_command_is_structured_and_redacted() {
    for args in [
        &["--json", "unknown-private-input"][..],
        &["--json", "recover", "forward-check", "private-path"][..],
        &["--json"][..],
    ] {
        let (ok, output, error) = call(args, "");
        assert!(!ok && error.is_empty());
        assert_eq!(
            output,
            concat!(
                r#"{"schema":1,"status":"invalid_command_or_arguments","authorized":false}"#,
                "\n"
            )
        );
    }
}
