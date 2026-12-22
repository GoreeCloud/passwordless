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

#[test]
fn vault_revision_history_and_legacy_reader() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let q = p.replace("=900", "=600");
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0, "{o}");
    let rev = o.lines().next().unwrap().to_owned();
    assert_eq!(cli(&["policy", "show", d.path()], b""), (0, p.into()));
    let (c, o) = cli(&["vault", "update", d.path(), &rev], q.as_bytes());
    assert_eq!(c, 0, "{o}");
    let next = o.lines().next().unwrap().to_owned();
    assert_ne!(rev, next);
    assert_eq!(cli(&["policy", "show", d.path()], b""), (0, q.clone()));
    let (c, h) = cli(&["--json", "vault", "history", d.path()], b"");
    assert_eq!(c, 0);
    assert!(h.contains(&rev) && h.contains(&next));
    assert_eq!(cli(&["vault", "update", d.path(), &rev], q.as_bytes()).0, 2);
    assert_eq!(
        cli(&["vault", "update", d.path(), &next], p.as_bytes()).0,
        2
    );
    assert_eq!(
        cli(&["vault", "update", d.path(), &next], q.as_bytes()).0,
        2
    );
    assert_eq!(cli(&["policy", "save", d.path()], p.as_bytes()).0, 2);
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
    assert_eq!(
        fs::metadata(d.0.join("policy-vault.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
#[test]
fn vault_concurrent_update_only_one_wins() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let a = p.replace("=900", "=600");
    let b = p.replace("=900", "=300");
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0);
    let rev = o.lines().next().unwrap();
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| cli(&["vault", "update", d.path(), rev], a.as_bytes()));
        let y = s.spawn(|| cli(&["vault", "update", d.path(), rev], b.as_bytes()));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    let (_, h) = cli(&["vault", "history", d.path()], b"");
    assert_eq!(h.lines().count(), 14);
}
#[test]
fn vault_and_legacy_creation_conflict() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| cli(&["vault", "init", d.path()], p.as_bytes()));
        let y = s.spawn(|| cli(&["policy", "save", d.path()], p.as_bytes()));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 0);
}
#[test]
fn vault_interruption_and_corruption_refused() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    assert_eq!(cli(&["vault", "init", d.path()], p.as_bytes()).0, 0);
    let file = d.0.join("policy-vault.conf");
    let before = fs::read(&file).unwrap();
    let lock = d.0.join(".policy-lock");
    fs::write(&lock, b"interrupted").unwrap();
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
    assert_eq!(cli(&["vault", "status", d.path()], b"").0, 2);
    assert!(lock.exists());
    assert_eq!(fs::read(&file).unwrap(), before);
    fs::remove_file(lock).unwrap();
    fs::write(&file, b"policy-vault=1\nrevision=invalid\n").unwrap();
    assert_eq!(cli(&["vault", "history", d.path()], b"").0, 2);
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
}
#[test]
fn vault_passsigner_uses_current_ceiling() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("test");
    let data = fs::read(key.with_extension("pub")).unwrap();
    let p = gc_passwordless::policy::DEFAULT;
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0);
    let rev = o.lines().next().unwrap();
    assert_eq!(
        cli(&["signer", "fixture", d.path(), "fixture", "120"], &data).0,
        0
    );
    assert_eq!(
        cli(
            &["vault", "update", d.path(), rev],
            p.replace("=900", "=60").as_bytes()
        )
        .0,
        0
    );
    assert_eq!(
        cli(&["signer", "fixture", d.path(), "fixture", "120"], &data).0,
        2
    );
    assert_eq!(
        cli(&["signer", "fixture", d.path(), "fixture", "60"], &data).0,
        0
    );
}
#[test]
fn vault_history_capacity_is_bounded() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0);
    let mut rev = o.lines().next().unwrap().to_owned();
    for i in 1..64 {
        let q = p.replace("=900", &format!("={}", 900 - i));
        let (c, o) = cli(&["vault", "update", d.path(), &rev], q.as_bytes());
        assert_eq!(c, 0, "{o}");
        rev = o.lines().next().unwrap().to_owned();
    }
    let (c, o) = cli(
        &["--json", "vault", "update", d.path(), &rev],
        p.replace("=900", "=800").as_bytes(),
    );
    assert_eq!(c, 2);
    assert!(o.contains("policy_history_full"));
    assert_eq!(
        cli(&["vault", "history", d.path()], b"").1.lines().count(),
        64 * 7
    );
}

#[test]
fn vault_offline_tightening_and_unsafe_file() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT
        .replace("offline_ttl_seconds=0", "offline_ttl_seconds=120");
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0);
    let rev = o.lines().next().unwrap();
    let next = p.replace("offline_ttl_seconds=120", "offline_ttl_seconds=60");
    let (c, o) = cli(&["vault", "update", d.path(), rev], next.as_bytes());
    assert_eq!(c, 0);
    let rev = o.lines().next().unwrap();
    let file = d.0.join("policy-vault.conf");
    let before = fs::read(&file).unwrap();
    assert_eq!(cli(&["vault", "update", d.path(), rev], p.as_bytes()).0, 2);
    assert_eq!(fs::read(&file).unwrap(), before);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(cli(&["vault", "status", d.path()], b"").0, 2);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let target = Fixture::new();
    let moved = target.0.join("saved");
    fs::rename(&file, &moved).unwrap();
    symlink(&moved, &file).unwrap();
    assert_eq!(cli(&["policy", "show", d.path()], b"").0, 2);
    assert_eq!(fs::read(&moved).unwrap(), before);
}
#[test]
fn vault_pending_marker_blocks_signer() {
    let d = Fixture::new();
    let keys = Fixture::new();
    let k = keys.key("test");
    let p = gc_passwordless::policy::DEFAULT;
    assert_eq!(cli(&["vault", "init", d.path()], p.as_bytes()).0, 0);
    let marker = d.0.join(".policy-vault-pending");
    fs::write(&marker, b"interrupted").unwrap();
    assert_eq!(
        cli(
            &["signer", "fixture", d.path(), "fixture", "60"],
            &fs::read(k.with_extension("pub")).unwrap()
        )
        .0,
        2
    );
    assert!(marker.exists());
    assert!(d.0.join("policy-vault.conf").exists());
}

#[test]
fn recovery_policy_readonly_and_marker_evidence() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    assert_eq!(cli(&["recover", "inspect", "policy", d.path()], b"").0, 2);
    assert_eq!(cli(&["vault", "init", d.path()], p.as_bytes()).0, 0);
    let file = d.0.join("policy-vault.conf");
    let before = fs::read(&file).unwrap();
    let (c, o) = cli(&["--json", "recover", "inspect", "policy", d.path()], b"");
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("no_observed_obstruction")
            && o.contains("\"valid\":1")
            && o.contains("\"repair_authorized\":false")
    );
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
    let lock = d.0.join(".policy-lock");
    let pending = d.0.join(".policy-vault-pending");
    let stage = d.0.join(format!(".policy-vault-stage-{}", "a".repeat(64)));
    for f in [&lock, &pending, &stage] {
        fs::write(f, b"synthetic-private-evidence").unwrap();
        fs::set_permissions(f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (c, o) = cli(&["--json", "recover", "inspect", "policy", d.path()], b"");
    assert_eq!(c, 2);
    assert!(
        o.contains("operation_present_or_interrupted")
            && o.contains("\"markers\":2")
            && o.contains("\"stages\":1")
            && o.contains("\"valid\":1")
    );
    assert!(!o.contains("synthetic-private-evidence"));
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 4);
    assert_eq!(fs::read(&file).unwrap(), before);
    for f in [&lock, &pending, &stage] {
        assert_eq!(fs::read(f).unwrap(), b"synthetic-private-evidence");
    }
}
#[test]
fn recovery_unknown_files_and_links_redacted() {
    let d = Fixture::new();
    let target = Fixture::new();
    let hidden = target.0.join("secret-marker-name");
    fs::write(&hidden, b"secret-marker-content").unwrap();
    symlink(&hidden, d.0.join("policy.conf")).unwrap();
    fs::write(
        d.0.join("secret-unrecognized-name"),
        b"secret-unrecognized-content",
    )
    .unwrap();
    let (c, o) = cli(&["--json", "recover", "inspect", "policy", d.path()], b"");
    assert_eq!(c, 2);
    assert!(
        o.contains("unsafe_or_invalid") && o.contains("\"unknown\":1") && o.contains("\"valid\":0")
    );
    assert!(!o.contains("secret-"));
    assert_eq!(fs::read(&hidden).unwrap(), b"secret-marker-content");
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 2);
}
#[test]
fn recovery_fifo_and_inventory_bound() {
    let d = Fixture::new();
    assert!(Command::new("/usr/bin/mkfifo")
        .arg(d.0.join("policy.conf"))
        .status()
        .unwrap()
        .success());
    assert_eq!(cli(&["recover", "inspect", "policy", d.path()], b"").0, 2);
    for i in 0..128 {
        fs::write(d.0.join(format!("file-{i}")), b"").unwrap();
    }
    let (c, o) = cli(&["--json", "recover", "inspect", "policy", d.path()], b"");
    assert_eq!(c, 2);
    assert!(o.contains("recovery_inspection_refused"));
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 129);
}
#[test]
fn recovery_registry_valid_and_malformed_records() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("fixture");
    let (c, o) = cli(
        &["device", "enroll", d.path()],
        &fs::read(key.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 0);
    let id = o.trim_end();
    let (c, o) = cli(&["--json", "recover", "inspect", "registry", d.path()], b"");
    assert_eq!(c, 0);
    assert!(o.contains("\"valid\":1") && !o.contains(id));
    let path = d.0.join(format!("device-{id}.record"));
    fs::write(&path, b"corrupted-secret-material").unwrap();
    let (c, o) = cli(&["--json", "recover", "inspect", "registry", d.path()], b"");
    assert_eq!(c, 2);
    assert!(o.contains("\"invalid\":1") && !o.contains("corrupted-secret-material"));
    assert_eq!(fs::read(&path).unwrap(), b"corrupted-secret-material");
}

#[test]
fn receipt_policy_content_and_comparison() {
    let d = Fixture::new();
    let copy = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    assert_eq!(cli(&["policy", "save", d.path()], p.as_bytes()).0, 0);
    assert_eq!(cli(&["policy", "save", copy.path()], p.as_bytes()).0, 0);
    let (c, o) = cli(&["recover", "receipt", "policy", d.path()], b"");
    assert_eq!(c, 0);
    let hash = o.trim_end();
    assert_eq!(hash.len(), 64);
    assert_eq!(
        cli(&["recover", "receipt", "policy", copy.path()], b""),
        (0, o.clone())
    );
    assert_eq!(
        cli(&["recover", "compare", "policy", d.path(), hash], b"").0,
        0
    );
    fs::write(copy.0.join("policy.conf"), p.replace("=900", "=600")).unwrap();
    let (c, out) = cli(
        &["--json", "recover", "compare", "policy", copy.path(), hash],
        b"",
    );
    assert_eq!(c, 2);
    assert!(out.contains("\"matches\":false") && !out.contains(hash));
    assert_eq!(
        cli(&["recover", "compare", "policy", d.path(), "invalid"], b"").0,
        2
    );
    assert_eq!(
        cli(&["recover", "receipt", "authority", d.path()], b"").0,
        2
    );
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 1);
}
#[test]
fn receipt_policy_interruption_and_revision_change() {
    let d = Fixture::new();
    let p = gc_passwordless::policy::DEFAULT;
    let (c, o) = cli(&["vault", "init", d.path()], p.as_bytes());
    assert_eq!(c, 0);
    let rev = o.lines().next().unwrap();
    let (c, o) = cli(&["recover", "receipt", "policy", d.path()], b"");
    assert_eq!(c, 0);
    let hash = o.trim_end();
    assert_eq!(
        cli(
            &["vault", "update", d.path(), rev],
            p.replace("=900", "=60").as_bytes()
        )
        .0,
        0
    );
    assert_eq!(
        cli(&["recover", "compare", "policy", d.path(), hash], b"").0,
        2
    );
    let marker = d.0.join(".policy-lock");
    fs::write(&marker, b"test marker").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    let (c, o) = cli(&["--json", "recover", "receipt", "policy", d.path()], b"");
    assert_eq!(c, 2);
    assert!(o.contains("recovery_receipt_refused") && !o.contains("\"digest\""));
    assert_eq!(fs::read(&marker).unwrap(), b"test marker");
}

#[test]
fn p256_signature_matches_only_its_own_tuple() {
    let d = Fixture::new();
    let make = |name: &str| {
        let p = d.0.join(name);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    };
    let (key, other) = (make("p256"), make("p256-other"));
    let c = "a".repeat(64);
    let sig = sign(&key, gc_passwordless::proof::NAMESPACE, &c);
    let check = |input: String| cli(&["proof", "verify"], input.as_bytes()).0;
    assert_eq!(check(envelope(&c, &key, &sig)), 0);
    assert_eq!(check(envelope(&"b".repeat(64), &key, &sig)), 2);
    assert_eq!(check(envelope(&c, &other, &sig)), 2);
    let wrong = sign(&key, "other-namespace", &c);
    assert_eq!(check(envelope(&c, &key, &wrong)), 2);
}
