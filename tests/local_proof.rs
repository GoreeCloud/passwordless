#![cfg(target_os = "linux")]
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "gc-pw-local-test-{}",
            gc_passwordless::local::random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn key(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli(args: &[&str], input: &[u8]) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8(o.stdout).unwrap(),
    )
}
fn sign(key: &Path, namespace: &str, challenge: &str) -> String {
    let mut p = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", namespace])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(challenge.as_bytes())
        .unwrap();
    let out = p.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}
fn envelope(challenge: &str, key: &Path, sig: &str) -> String {
    format!(
        "{challenge}\n{}\n{sig}",
        fs::read_to_string(key.with_extension("pub"))
            .unwrap()
            .trim_end()
    )
}
#[test]
fn policy_create_show_no_replace() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    assert_eq!(
        cli(&["--json", "policy", "save", d.path()], p.as_bytes()).0,
        0
    );
    assert_eq!(
        fs::metadata(d.0.join("policy.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(cli(&["policy", "show", d.path()], b""), (0, p.to_string()));
    assert_eq!(
        cli(
            &["policy", "save", d.path()],
            p.replace("=900", "=600").as_bytes()
        )
        .0,
        2
    );
    assert_eq!(fs::read_to_string(d.0.join("policy.conf")).unwrap(), p);
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
}
#[test]
fn invalid_policy_no_write() {
    let d = Fixture::new();
    assert_eq!(cli(&["policy", "save", d.path()], b"schema=1").0, 2);
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0);
}
#[test]
fn unsafe_dir_and_symlink_rejected() {
    let d = Fixture::new();
    let target = Fixture::new();
    let link = d.0.join("link");
    symlink(&target.0, &link).unwrap();
    assert_eq!(
        cli(
            &["policy", "save", link.to_str().unwrap()],
            gc_passwordless::policy::DEFAULT.as_bytes()
        )
        .0,
        2
    );
    fs::set_permissions(&target.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        cli(
            &["policy", "save", target.path()],
            gc_passwordless::policy::DEFAULT.as_bytes()
        )
        .0,
        2
    );
}
#[test]
fn unsafe_file_rejected() {
    let d = Fixture::new();
    let other = Fixture::new();
    let target = other.0.join("file");
    fs::write(&target, gc_passwordless::policy::DEFAULT).unwrap();
    let p = d.0.join("policy.conf");
    symlink(&target, &p).unwrap();
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
    assert_eq!(
        cli(
            &["policy", "save", d.path()],
            gc_passwordless::policy::DEFAULT.as_bytes()
        )
        .0,
        2
    );
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        gc_passwordless::policy::DEFAULT
    );
    fs::remove_file(&p).unwrap();
    fs::write(&p, gc_passwordless::policy::DEFAULT).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&p, d.0.join("extra")).unwrap();
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
}
#[test]
fn challenge_random_format() {
    let (a, x) = cli(&["proof", "challenge"], b"");
    let (b, y) = cli(&["proof", "challenge"], b"");
    assert_eq!((a, b), (0, 0));
    assert_ne!(x, y);
    assert_eq!(x.trim_end().len(), 64);
    assert!(x
        .trim_end()
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}
#[test]
fn genuine_signature_wrong_key_message_namespace_and_replay() {
    let d = Fixture::new();
    let key = d.key("key");
    let other = d.key("other");
    let c = "a".repeat(64);
    let sig = sign(&key, gc_passwordless::proof::NAMESPACE, &c);
    let e = envelope(&c, &key, &sig);
    let (code, out) = cli(&["--json", "proof", "verify"], e.as_bytes());
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("signature_matches_supplied_tuple")
            && out.contains("\"freshness_verified\":false")
            && out.contains("\"authorized\":false")
    );
    assert_eq!(cli(&["proof", "verify"], e.as_bytes()).0, 0);
    assert_eq!(
        cli(
            &["proof", "verify"],
            envelope(&"b".repeat(64), &key, &sig).as_bytes()
        )
        .0,
        2
    );
    assert_eq!(
        cli(&["proof", "verify"], envelope(&c, &other, &sig).as_bytes()).0,
        2
    );
    let wrong = sign(&key, "other-namespace", &c);
    assert_eq!(
        cli(&["proof", "verify"], envelope(&c, &key, &wrong).as_bytes()).0,
        2
    );
}

#[test]
fn concurrent_create_only_one_wins() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let q = p.replace("=900", "=600");
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| cli(&["policy", "save", d.path()], p.as_bytes()));
        let b = s.spawn(|| cli(&["policy", "save", d.path()], q.as_bytes()));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(matches!((a.0, b.0), (0, 2) | (2, 0)));
    let actual = fs::read_to_string(d.0.join("policy.conf")).unwrap();
    assert!(actual == p || actual == q);
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
}
#[test]
fn fifo_rejected_without_waiting() {
    let d = Fixture::new();
    let p = d.0.join("policy.conf");
    assert!(Command::new("/usr/bin/mkfifo")
        .arg(&p)
        .status()
        .unwrap()
        .success());
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
}
