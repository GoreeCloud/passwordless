//! CredentialRadar end-to-end checks with disposable keys generated per run.
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

static NEXT: AtomicU32 = AtomicU32::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "gc-pw-radar-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn key(&self, name: &str, args: &[&str]) -> String {
        let path = self.0.join(name);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-N", "", "-C", "private-comment", "-f"])
            .arg(&path)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success());
        let text = fs::read_to_string(path.with_extension("pub")).unwrap();
        text.trim_end().to_owned()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn radar(json: bool, input: &[u8]) -> (Option<i32>, String, String) {
    radar_kind("authorized-keys", json, input)
}
fn radar_kind(kind: &str, json: bool, input: &[u8]) -> (Option<i32>, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"));
    if json {
        command.arg("--json");
    }
    let mut child = command
        .args(["radar", kind])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

fn result(line: usize, algorithm: &str, bits: &str, findings: &str, advisories: &str) -> String {
    format!(
        r#"{{"line":{line},"algorithm":"{algorithm}","bits":{bits},"hardware_backed":false,"findings":[{findings}],"advisories":[{advisories}]}}"#
    )
}

#[test]
fn mixed_file_is_classified_without_disclosure() {
    let s = Scratch::new();
    let good = s.key("good", &["-t", "ed25519"]);
    let other = s.key("other", &["-t", "ed25519"]);
    let weak = s.key("weak", &["-t", "rsa", "-b", "1024"]);
    let medium = s.key("medium", &["-t", "rsa", "-b", "2048"]);
    let ca = s.key("ca", &["-t", "ecdsa", "-b", "256"]);
    let input = format!(
        "# private-comment\n\nrestrict,expiry-time=\"20991231Z\" {good}\n\
         from=\"192.0.2.7\",expiry-time=\"20200101Z\" {other}\n{weak}\n{medium}\n{good}\n\
         cert-authority,principals=\"private-principal\" {ca}\nprivate-option {other}\n\
         ssh-ed25519 AAAAprivate\nprivate-garbage\n"
    );
    let (code, output, error) = radar(true, input.as_bytes());
    assert_eq!((code, error.as_str()), (Some(0), ""));
    let common = r#""no_expiry","no_source_command_or_restrict_limit""#;
    let expected = [
        result(3, "ssh-ed25519", "256", "", ""),
        result(4, "ssh-ed25519", "256", r#""expired""#, ""),
        result(5, "ssh-rsa", "1024", r#""weak_key""#, common),
        result(
            6,
            "ssh-rsa",
            "2048",
            "",
            &format!(r#""rsa_below_3072_bits",{common}"#),
        ),
        result(7, "ssh-ed25519", "256", r#""duplicate_key""#, common),
        result(
            8,
            "ecdsa-sha2-nistp256",
            "256",
            r#""trusts_certificate_authority""#,
            common,
        ),
        result(9, "ssh-ed25519", "null", r#""unusable_options""#, ""),
        result(10, "ssh-ed25519", "null", r#""rejected_by_openssh""#, ""),
        result(11, "unrecognized", "null", r#""malformed_entry""#, ""),
    ]
    .join(",");
    assert_eq!(
        output,
        format!(
            r#"{{"schema":1,"source":"untrusted_stdin_authorized_keys","status":"review_required","entries":9,"entries_with_findings":7,"hardware_backed_entries":0,"clock_verified":false,"trusted":false,"authorized":false,"host_mutation":false,"results":[{expected}]}}"#
        ) + "\n"
    );
    let (code, human, error) = radar(false, input.as_bytes());
    assert_eq!((code, error.as_str()), (Some(0), ""));
    assert!(human.contains("line 5: ssh-rsa, 1024 bits\n  review: weak_key\n"));
    for text in [&output, &human] {
        assert!(!text.contains("private-") && !text.contains("AAAA") && !text.contains("192.0.2"));
    }
}

#[test]
fn statuses_without_findings() {
    let s = Scratch::new();
    let key = s.key("key", &["-t", "ed25519"]);
    for (input, status) in [
        (String::new(), "no_entries"),
        (format!("{key}\n"), "advisories_only"),
        (format!("{key}\r\n"), "advisories_only"),
        (
            format!("restrict,expiry-time=\"20991231Z\" {key}"),
            "no_selected_findings",
        ),
    ] {
        let (code, output, _) = radar(true, input.as_bytes());
        assert_eq!(code, Some(0));
        assert!(
            output.contains(&format!(r#""status":"{status}""#)),
            "{status}"
        );
    }
}

#[test]
fn hardware_backed_format_and_touch_waiver() {
    // Synthetic public encoding: 32 zero bytes and application "ssh:". No device.
    let sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABHNzaDo=";
    let (code, output, _) = radar(
        true,
        format!("no-touch-required,restrict {sk}\n").as_bytes(),
    );
    assert_eq!(code, Some(0));
    assert!(output.contains(r#""hardware_backed_entries":1"#));
    assert!(output.contains(r#""findings":["touch_not_required"]"#));
}

#[test]
fn full_size_file_is_reviewed_and_one_more_refused() {
    let s = Scratch::new();
    let key = s.key("key", &["-t", "ed25519"]);
    let (code, output, _) = radar(true, format!("{key}\n").repeat(256).as_bytes());
    assert_eq!(code, Some(0));
    assert!(output.contains(r#""entries":256,"entries_with_findings":255"#));
    let (code, output, _) = radar(true, format!("{key}\n").repeat(257).as_bytes());
    assert_eq!(code, Some(2));
    assert!(output.contains(r#""status":"too_many_entries""#));
}

#[test]
fn refusals_are_structured_and_redacted() {
    for (input, status) in [
        (
            &b"-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-body\n"[..],
            "private_key_material_refused",
        ),
        (&b"private-\x00"[..], "invalid_authorized_keys_input"),
        (&b"private-\xff"[..], "invalid_authorized_keys_input"),
        (&[b'x'; 65_537][..], "invalid_authorized_keys_input"),
    ] {
        let (code, output, error) = radar(true, input);
        assert_eq!((code, error.as_str()), (Some(2), ""));
        assert_eq!(
            output,
            format!(r#"{{"schema":1,"status":"{status}","trusted":false,"authorized":false}}"#)
                + "\n"
        );
        let (code, output, error) = radar(false, input);
        assert_eq!((code, output.as_str()), (Some(2), ""));
        assert_eq!(error, format!("CredentialRadar refused: {status}\n"));
    }
}

#[test]
fn known_hosts_file_is_classified_without_disclosure() {
    let s = Scratch::new();
    let bare = |name: &str, args: &[&str]| {
        let line = s.key(name, args);
        line.split(' ').take(2).collect::<Vec<_>>().join(" ")
    };
    let old = bare("old", &["-t", "ed25519"]);
    let new = bare("new", &["-t", "ed25519"]);
    let weak = bare("weak", &["-t", "rsa", "-b", "1024"]);
    let input = format!(
        "# private-note\nprivate-host,192.0.2.7 {old} private-comment\nPRIVATE-HOST {new}\n\
         * {weak}\n@revoked private-other {new}\n@private {new}\n"
    );
    let (code, output, error) = radar_kind("known-hosts", true, input.as_bytes());
    assert_eq!((code, error.as_str()), (Some(0), ""));
    let shown = r#""host_names_not_hashed""#;
    let conflict = r#""different_key_for_same_host""#;
    let expected = [
        result(2, "ssh-ed25519", "256", conflict, shown),
        result(
            3,
            "ssh-ed25519",
            "256",
            &format!(r#""key_also_marked_revoked",{conflict}"#),
            shown,
        ),
        result(
            4,
            "ssh-rsa",
            "1024",
            r#""weak_key","matches_every_host""#,
            shown,
        ),
        result(
            5,
            "ssh-ed25519",
            "256",
            "",
            &format!(r#""marked_revoked",{shown}"#),
        ),
        result(6, "unrecognized", "null", r#""malformed_entry""#, ""),
    ]
    .join(",");
    assert!(
        output.ends_with(&format!("\"results\":[{expected}]}}\n")),
        "{output}"
    );
    assert!(output.contains(r#""source":"untrusted_stdin_known_hosts","status":"review_required","entries":5,"entries_with_findings":4"#));
    let (_, human, _) = radar_kind("known-hosts", false, input.as_bytes());
    for text in [&output, &human] {
        let text = text.to_lowercase();
        assert!(!text.contains("private-") && !text.contains("aaaa") && !text.contains("192.0.2"));
    }
}
