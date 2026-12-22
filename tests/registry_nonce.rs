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
            "gc-pw-registry-test-{}",
            gc_passwordless::local::random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn key(&self, name: &str) -> PathBuf {
        self.typed_key(name, &["-t", "ed25519"])
    }
    fn typed_key(&self, name: &str, kind: &[&str]) -> PathBuf {
        let p = self.0.join(name);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(kind)
            .args(["-q", "-N", "", "-C", "fixture", "-f"])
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
    let mut p = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(input).unwrap();
    let o = p.wait_with_output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8(o.stdout).unwrap(),
    )
}
fn sign_raw(key: &Path, challenge: &str, namespace: &str) -> Vec<u8> {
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
    out.stdout
}
fn sign(key: &Path, id: &str, session: &str, nonce: &str) -> Vec<u8> {
    sign_raw(
        key,
        &format!("device={id}\nsession={session}\nnonce={nonce}\n"),
        gc_passwordless::registry::NAMESPACE,
    )
}
fn enroll(d: &Fixture, key: &Path) -> String {
    let (c, o) = cli(
        &["device", "enroll", d.path()],
        &fs::read(key.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 0, "{o}");
    o.trim_end().into()
}
fn issue(d: &Fixture, id: &str, session: &str, ttl: &str) -> String {
    let (c, o) = cli(&["nonce", "issue", d.path(), id, session, ttl], b"");
    assert_eq!(c, 0, "{o}");
    o.trim_end().into()
}
fn verify(d: &Fixture, id: &str, session: &str, sig: &[u8]) -> (i32, String) {
    cli(&["--json", "nonce", "verify", d.path(), id, session], sig)
}
#[test]
fn single_use_and_context() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let n = issue(&d, &id, &a, "120");
    let sig = sign(&key, &id, &a, &n);
    let (c, o) = verify(&d, &id, &b, &sig);
    assert_eq!(c, 2);
    assert!(o.contains("challenge_context_mismatch"));
    let (c, o) = verify(&d, &id, &a, &sig);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("single_use_consumed") && o.contains("\"authorized\":false"));
    let (c, o) = verify(&d, &id, &a, &sig);
    assert_eq!(c, 2);
    assert!(o.contains("challenge_not_active"));
    assert_eq!(
        fs::metadata(d.0.join(format!("device-{id}.record")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
#[test]
fn wrong_key_burns_attempt() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let wrong = k.key("wrong");
    let id = enroll(&d, &key);
    let s = "c".repeat(64);
    let n = issue(&d, &id, &s, "120");
    assert_eq!(verify(&d, &id, &s, &sign(&wrong, &id, &s, &n)).0, 2);
    let (c, o) = verify(&d, &id, &s, &sign(&key, &id, &s, &n));
    assert_eq!(c, 2);
    assert!(o.contains("challenge_not_active"));
}
#[test]
fn expiry() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "d".repeat(64);
    let n = issue(&d, &id, &s, "1");
    let sig = sign(&key, &id, &s, &n);
    std::thread::sleep(std::time::Duration::from_millis(1150));
    let (c, o) = verify(&d, &id, &s, &sig);
    assert_eq!(c, 2);
    assert!(o.contains("challenge_expired"));
    assert!(verify(&d, &id, &s, &sig).1.contains("challenge_not_active"));
}
#[test]
fn revoke_and_duplicate() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "e".repeat(64);
    let n = issue(&d, &id, &s, "120");
    assert_eq!(cli(&["device", "revoke", d.path(), &id], b"").0, 0);
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &n))
        .1
        .contains("device_revoked"));
    assert_eq!(cli(&["nonce", "issue", d.path(), &id, &s, "120"], b"").0, 2);
    let (c, o) = cli(
        &["--json", "device", "enroll", d.path()],
        &fs::read(key.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 2);
    assert!(o.contains("device_key_already_registered"));
}
#[test]
fn new_challenge_supersedes_old() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "f".repeat(64);
    let a = issue(&d, &id, &s, "120");
    let b = issue(&d, &id, &s, "120");
    assert_ne!(a, b);
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &a))
        .1
        .contains("signature_rejected"));
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &b))
        .1
        .contains("challenge_not_active"));
}
#[test]
fn concurrent_verify_only_one_succeeds() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "1".repeat(64);
    let n = issue(&d, &id, &s, "120");
    let sig = sign(&key, &id, &s, &n);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| verify(&d, &id, &s, &sig));
        let b = scope.spawn(|| verify(&d, &id, &s, &sig));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(matches!((a.0, b.0), (0, 2) | (2, 0)));
    assert!(verify(&d, &id, &s, &sig).1.contains("challenge_not_active"));
}
#[test]
fn interrupted_marker_and_stage_refuse() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let marker = d.0.join(".registry-lock");
    fs::write(&marker, "interrupted").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    let (c, o) = cli(&["--json", "device", "status", d.path(), &id], b"");
    assert_eq!(c, 2);
    assert!(o.contains("registry_busy_or_interrupted"));
    assert!(marker.exists());
    fs::remove_file(marker).unwrap();
    let stage = d.0.join(".registry-stage-fixture");
    fs::write(&stage, "interrupted").unwrap();
    assert_eq!(cli(&["device", "status", d.path(), &id], b"").0, 2);
    assert!(stage.exists());
}
#[test]
fn unsafe_record_refused() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let record = d.0.join(format!("device-{id}.record"));
    let copy = k.0.join("record");
    fs::rename(&record, &copy).unwrap();
    symlink(&copy, &record).unwrap();
    assert_eq!(cli(&["device", "status", d.path(), &id], b"").0, 2);
    assert!(copy.exists());
}
#[test]
fn malformed_and_out_of_bounds() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "2".repeat(64);
    for ttl in ["0", "121"] {
        assert_eq!(cli(&["nonce", "issue", d.path(), &id, &s, ttl], b"").0, 2);
    }
    assert_eq!(
        cli(&["nonce", "issue", d.path(), &id, "../bad", "120"], b"").0,
        2
    );
    assert_eq!(cli(&["device", "status", d.path(), "../bad"], b"").0, 2);
    assert_eq!(
        cli(&["device", "enroll", d.path()], &fs::read(&key).unwrap()).0,
        2
    );
}

#[test]
fn distinct_namespace_and_signed_context() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "3".repeat(64);
    let n = issue(&d, &id, &s, "120");
    let msg = format!("device={id}\nsession={s}\nnonce={n}\n");
    assert_eq!(
        verify(
            &d,
            &id,
            &s,
            &sign_raw(&key, &msg, gc_passwordless::proof::NAMESPACE)
        )
        .0,
        2
    );
    let n = issue(&d, &id, &s, "120");
    assert_eq!(
        verify(&d, &id, &s, &sign(&key, &id, &"4".repeat(64), &n)).0,
        2
    );
    let n = issue(&d, &id, &s, "120");
    assert_eq!(verify(&d, &id, &s, &sign(&key, &id, &s, &n)).0, 0);
}
#[test]
fn synthetic_boot_mismatch_consumed() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "5".repeat(64);
    let n = issue(&d, &id, &s, "120");
    let p = d.0.join(format!("device-{id}.record"));
    let raw = fs::read_to_string(&p).unwrap();
    let old = raw.lines().find(|x| x.starts_with("boot=")).unwrap();
    let replacement = if old == "boot=00000000-0000-0000-0000-000000000000" {
        "boot=11111111-1111-1111-1111-111111111111"
    } else {
        "boot=00000000-0000-0000-0000-000000000000"
    };
    fs::write(&p, raw.replace(old, replacement)).unwrap();
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &n))
        .1
        .contains("challenge_expired"));
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &n))
        .1
        .contains("challenge_not_active"));
}
#[test]
fn malformed_signature_consumed() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let s = "6".repeat(64);
    let n = issue(&d, &id, &s, "120");
    assert!(verify(&d, &id, &s, b"invalid")
        .1
        .contains("signature_rejected"));
    assert!(verify(&d, &id, &s, &sign(&key, &id, &s, &n))
        .1
        .contains("challenge_not_active"));
}
#[test]
fn lifetime_capacity_and_revoked_record_retention() {
    let d = Fixture::new();
    let k = Fixture::new();
    let mut ids = Vec::new();
    for i in 0..32 {
        let key = k.key(&format!("key-{i}"));
        ids.push(enroll(&d, &key));
    }
    assert_eq!(cli(&["device", "revoke", d.path(), &ids[0]], b"").0, 0);
    let key = k.key("overflow");
    let (c, o) = cli(
        &["--json", "device", "enroll", d.path()],
        &fs::read(key.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 2);
    assert!(o.contains("registry_capacity_reached"));
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 32);
}
#[test]
fn separate_device_challenges_and_revocation() {
    let d = Fixture::new();
    let k = Fixture::new();
    let a = k.key("a");
    let b = k.key("b");
    let id_a = enroll(&d, &a);
    let id_b = enroll(&d, &b);
    let s = "7".repeat(64);
    let na = issue(&d, &id_a, &s, "120");
    let nb = issue(&d, &id_b, &s, "120");
    assert_eq!(cli(&["device", "revoke", d.path(), &id_a], b"").0, 0);
    assert!(verify(&d, &id_a, &s, &sign(&a, &id_a, &s, &na))
        .1
        .contains("device_revoked"));
    assert_eq!(verify(&d, &id_b, &s, &sign(&b, &id_b, &s, &nb)).0, 0);
}

#[test]
fn receipt_registry_tracks_consumption_and_revocation() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let receipt = || {
        let (c, o) = cli(&["recover", "receipt", "registry", d.path()], b"");
        assert_eq!(c, 0, "{o}");
        o.trim_end().to_owned()
    };
    let initial = receipt();
    let session = "a".repeat(64);
    let nonce = issue(&d, &id, &session, "120");
    let active = receipt();
    assert_ne!(initial, active);
    assert_eq!(
        verify(&d, &id, &session, &sign(&key, &id, &session, &nonce)).0,
        0
    );
    assert_eq!(receipt(), initial); // equality is content, NOT proof of freshness
    assert_eq!(cli(&["device", "revoke", d.path(), &id], b"").0, 0);
    assert_ne!(receipt(), initial);
    assert_eq!(
        cli(&["recover", "compare", "registry", d.path(), &active], b"").0,
        2
    );
}
#[test]
fn invalid_registry_inventory_preserves_lock() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.key("key");
    let id = enroll(&d, &key);
    let record = d.0.join(format!("device-{id}.record"));
    fs::write(&record, b"malformed fixture").unwrap();
    assert_eq!(cli(&["device", "status", d.path(), &id], b"").0, 2);
    let marker = d.0.join(".registry-lock");
    assert!(marker.exists());
    assert_eq!(fs::read(&marker).unwrap(), b"registry-operation-v1\n");
    assert_eq!(cli(&["recover", "receipt", "registry", d.path()], b"").0, 2);
    assert_eq!(fs::read(&record).unwrap(), b"malformed fixture");
}

const P256: &[&str] = &["-t", "ecdsa", "-b", "256"];
#[test]
fn p256_device_is_single_use_and_revocable() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.typed_key("key", P256);
    let wrong = k.typed_key("wrong", P256);
    let id = enroll(&d, &key);
    let s = "a".repeat(64);
    let n = issue(&d, &id, &s, "120");
    let sig = sign(&key, &id, &s, &n);
    let (c, o) = verify(&d, &id, &s, &sig);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("single_use_consumed") && o.contains("\"authorized\":false"));
    let (c, o) = verify(&d, &id, &s, &sig);
    assert!(c == 2 && o.contains("challenge_not_active"), "{o}");
    let n = issue(&d, &id, &s, "120");
    let (c, o) = verify(&d, &id, &s, &sign(&wrong, &id, &s, &n));
    assert!(c == 2 && o.contains("signature_rejected"), "{o}");
    let (c, o) = verify(&d, &id, &s, &sign(&key, &id, &s, &n));
    assert!(c == 2 && o.contains("challenge_not_active"), "{o}");
    let public = fs::read(key.with_extension("pub")).unwrap();
    let (c, o) = cli(&["--json", "device", "enroll", d.path()], &public);
    assert!(c == 2 && o.contains("device_key_already_registered"), "{o}");
    assert_eq!(cli(&["device", "revoke", d.path(), &id], b"").0, 0);
    assert_eq!(cli(&["nonce", "issue", d.path(), &id, &s, "60"], b"").0, 2);
}
#[test]
fn p256_alternate_spelling_and_other_types_are_refused() {
    let d = Fixture::new();
    let k = Fixture::new();
    let key = k.typed_key("key", P256);
    let text = fs::read_to_string(key.with_extension("pub")).unwrap();
    let line: Vec<_> = text.split(' ').take(2).collect();
    let line = line.join(" ");
    // Set an unused trailing bit: the same key bytes, spelled differently.
    let last = line.as_bytes()[line.len() - 2];
    let other = match last {
        b'8' => '9',
        b => char::from(b + 1),
    };
    let alias = format!("{}{other}=", &line[..line.len() - 2]);
    assert_ne!(alias, line);
    let refused = |input: &[u8]| {
        let (c, o) = cli(&["--json", "device", "enroll", d.path()], input);
        assert!(c == 2 && o.contains("invalid_registry_input"), "{o}");
    };
    refused(alias.as_bytes());
    for (name, bits) in [("p384", "384"), ("p521", "521")] {
        let other = k.typed_key(name, &["-t", "ecdsa", "-b", bits]);
        refused(&fs::read(other.with_extension("pub")).unwrap());
    }
    let rsa = k.typed_key("rsa", &["-t", "rsa", "-b", "2048"]);
    refused(&fs::read(rsa.with_extension("pub")).unwrap());
    enroll(&d, &key);
}
