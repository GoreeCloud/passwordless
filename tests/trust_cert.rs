#![cfg(target_os = "linux")]
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
const P: &str = "fixture";
const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "gc-pw-trust-test-{}",
            gc_passwordless::local::random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    // tests/trust_cert_p256.rs includes this file as a module to repeat every
    // test with a P-256 certificate subject.
    fn subject_key(&self, n: &str) -> PathBuf {
        if !module_path!().starts_with("trust_cert_p256") {
            return self.key(n);
        }
        let p = self.0.join(n);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-C", "fixture", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    }
    fn key(&self, n: &str) -> PathBuf {
        let p = self.0.join(n);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    }
}
impl Drop for Temp {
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
    let out = p.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}
fn cert(ca: &Path, user: &Path, principal: Option<&str>, valid: &str, opts: &[&str]) -> PathBuf {
    let mut cmd = Command::new("/usr/bin/ssh-keygen");
    cmd.args(["-q", "-s"])
        .arg(ca)
        .args(["-I", "fixture", "-V", valid, "-O", "clear"]);
    if let Some(p) = principal {
        cmd.args(["-n", p]);
    }
    cmd.args(opts).arg(user.with_extension("pub"));
    assert!(cmd.status().unwrap().success());
    user.with_file_name(format!(
        "{}-cert.pub",
        user.file_name().unwrap().to_str().unwrap()
    ))
}
fn krl(d: &Temp, source: &Path) -> Vec<u8> {
    let p = d.0.join("test.krl");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-k", "-f"])
        .arg(&p)
        .arg(source)
        .status()
        .unwrap()
        .success());
    fs::read(p).unwrap()
}
fn anchor(d: &Temp, ca: &Path) {
    assert_eq!(
        cli(
            &["trust", "anchor", d.path(), P],
            &fs::read(ca.with_extension("pub")).unwrap()
        )
        .0,
        0
    );
}
fn import(d: &Temp, krl: &[u8]) {
    assert_eq!(cli(&["trust", "krl", d.path()], krl).0, 0);
}
fn sign(key: &Path, principal: &str, nonce: &str, ns: &str) -> Vec<u8> {
    let mut p = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(key)
        .args(["-n", ns])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(format!("principal={principal}\nchallenge={nonce}\n").as_bytes())
        .unwrap();
    let o = p.wait_with_output().unwrap();
    assert!(o.status.success());
    o.stdout
}
fn check(d: &Temp, principal: &str, nonce: &str, sig: &[u8]) -> (i32, String) {
    cli(
        &["--json", "cert", "verify", d.path(), principal, nonce],
        sig,
    )
}
fn empty_setup() -> (Temp, Temp, PathBuf, PathBuf) {
    let d = Temp::new();
    let k = Temp::new();
    let ca = k.key("ca");
    let user = k.subject_key("user");
    anchor(&d, &ca);
    import(&d, &krl(&k, Path::new("/dev/null")));
    (d, k, ca, user)
}
#[test]
fn valid_profile_and_no_authorization() {
    let (d, _k, ca, user) = empty_setup();
    let cert = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let sig = sign(&cert, P, NONCE, gc_passwordless::trust::NAMESPACE);
    let (c, o) = check(&d, P, NONCE, &sig);
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("ca_snapshot_matched")
            && o.contains("\"authorized\":false")
            && o.contains("\"freshness_verified\":false")
    );
    assert_eq!(check(&d, P, NONCE, &sig).0, 0);
    assert_eq!(check(&d, P, &"a".repeat(64), &sig).0, 2);
}
#[test]
fn missing_krl_and_immutable_store() {
    let d = Temp::new();
    let k = Temp::new();
    let ca = k.key("ca");
    let user = k.key("user");
    anchor(&d, &ca);
    let cert = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let sig = sign(&cert, P, NONCE, gc_passwordless::trust::NAMESPACE);
    assert_eq!(check(&d, P, NONCE, &sig).0, 2);
    assert!(cli(&["--json", "trust", "status", d.path()], b"")
        .1
        .contains("\"krl_present\":false"));
    assert_eq!(cli(&["trust", "krl", d.path()], b"garbage").0, 2);
    let data = krl(&k, Path::new("/dev/null"));
    import(&d, &data);
    assert_eq!(cli(&["trust", "krl", d.path()], &data).0, 2);
    assert_eq!(
        cli(
            &["trust", "anchor", d.path(), P],
            &fs::read(ca.with_extension("pub")).unwrap()
        )
        .0,
        2
    );
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 2);
    for n in ["anchor.conf", "revocations.krl"] {
        assert_eq!(
            fs::metadata(d.0.join(n)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
#[test]
fn wrong_ca_principal_namespace_and_bare_key() {
    let (d, k, ca, user) = empty_setup();
    let other = k.key("other");
    let c = cert(&other, &user, Some(P), "-1m:+5m", &[]);
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
    let c = cert(&ca, &user, Some("other"), "-1m:+5m", &[]);
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    assert_eq!(
        check(
            &d,
            "other",
            NONCE,
            &sign(&c, "other", NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&c, P, NONCE, gc_passwordless::proof::NAMESPACE)
        )
        .0,
        2
    );
    // use the CA key itself, not a certificate; cert-authority option must not admit it
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&ca, P, NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
}
#[test]
fn profile_rejects_critical_extensions_multi_host_and_long_lifetime() {
    let (d, _k, ca, user) = empty_setup();
    for (principal, valid, opts) in [
        (Some(P), "-1m:+5m", vec!["-O", "force-command=/bin/false"]),
        (Some(P), "-1m:+5m", vec!["-O", "permit-pty"]),
        (Some("fixture,other"), "-1m:+5m", vec![]),
        (Some(P), "-1m:+5m", vec!["-h"]),
        (Some(P), "-1m:+40m", vec![]),
        (None, "-1m:+5m", vec![]),
        (Some(P), "-10m:-5m", vec![]),
        (Some(P), "+5m:+10m", vec![]),
    ] {
        let c = cert(&ca, &user, principal, valid, &opts);
        let sig = sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE);
        let (code, out) = check(&d, P, NONCE, &sig);
        assert_eq!(code, 2, "{principal:?} {valid} {opts:?}: {out}");
    }
}
#[test]
fn revoked_certificate_and_ca() {
    for revoke_ca in [false, true] {
        let d = Temp::new();
        let k = Temp::new();
        let ca = k.key("ca");
        let user = k.key("user");
        let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
        anchor(&d, &ca);
        let source = if revoke_ca {
            ca.with_extension("pub")
        } else {
            c.clone()
        };
        import(&d, &krl(&k, &source));
        assert_eq!(
            check(
                &d,
                P,
                NONCE,
                &sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
            )
            .0,
            2
        );
    }
}
#[test]
fn unsafe_store_and_input() {
    let (d, _k, ca, user) = empty_setup();
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let sig = sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE);
    assert_eq!(check(&d, "*", NONCE, &sig).0, 2);
    assert_eq!(check(&d, P, "not-hex", &sig).0, 2);
    assert_eq!(check(&d, P, NONCE, b"invalid").0, 2);
    let krl = d.0.join("revocations.krl");
    let moved = d.0.join("other");
    fs::rename(&krl, &moved).unwrap();
    symlink(&moved, &krl).unwrap();
    assert_eq!(check(&d, P, NONCE, &sig).0, 2);
}

#[test]
fn interrupted_state_and_malformed_krl_refused() {
    let d = Temp::new();
    let k = Temp::new();
    let ca = k.key("ca");
    anchor(&d, &ca);
    assert_eq!(
        cli(&["trust", "krl", d.path()], b"SSHKRL\n\0truncated").0,
        2
    );
    assert!(!d.0.join("revocations.krl").exists());
    let data = krl(&k, Path::new("/dev/null"));
    let stage = d.0.join(".trust-stage-fixture");
    fs::write(&stage, b"interrupted").unwrap();
    assert_eq!(cli(&["trust", "krl", d.path()], &data).0, 2);
    assert!(stage.exists());
    fs::remove_file(&stage).unwrap();
    import(&d, &data);
    fs::set_permissions(
        d.0.join("revocations.krl"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_eq!(cli(&["trust", "status", d.path()], b"").0, 2);
}
#[test]
fn profile_rejects_unbounded_and_unsafe_key_id() {
    let (d, _k, ca, user) = empty_setup();
    let c = cert(&ca, &user, Some(P), "always:forever", &[]);
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &["-I", "unsafe key id"]);
    assert_eq!(
        check(
            &d,
            P,
            NONCE,
            &sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
}

fn flow_issue(reg: &Temp, trust: &Temp, id: &str, session: &str, ttl: &str) -> (String, String) {
    let (c, o) = cli(
        &[
            "certflow",
            "issue",
            reg.path(),
            trust.path(),
            id,
            session,
            P,
            ttl,
        ],
        b"",
    );
    assert_eq!(c, 0, "{o}");
    let mut l = o.lines();
    (l.next().unwrap().into(), l.next().unwrap().into())
}
fn flow_sign(
    cert: &Path,
    id: &str,
    session: &str,
    nonce: &str,
    snapshot: &str,
    ns: &str,
) -> Vec<u8> {
    let mut p = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(cert)
        .args(["-n", ns])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(
            format!("device={id}\nsession={session}\nnonce={nonce}\ntrust={snapshot}\n").as_bytes(),
        )
        .unwrap();
    let out = p.wait_with_output().unwrap();
    assert!(out.status.success());
    out.stdout
}
fn flow_verify(reg: &Temp, trust: &Temp, id: &str, session: &str, sig: &[u8]) -> (i32, String) {
    cli(
        &[
            "--json",
            "certflow",
            "verify",
            reg.path(),
            trust.path(),
            id,
            session,
            P,
        ],
        sig,
    )
}
const FLOW_NS: &str = "goreecloud-passwordless-certflow-v1";
fn flow_enroll(reg: &Temp, user: &Path) -> String {
    let (c, o) = cli(
        &["device", "enroll", reg.path()],
        &fs::read(user.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 0, "{o}");
    o.trim_end().into()
}
#[test]
fn certflow_valid_replay_and_mode_isolation() {
    let (trust, _k, ca, user) = empty_setup();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "a".repeat(64);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    let sig = flow_sign(&c, &id, &s, &n, &d, FLOW_NS);
    assert_eq!(cli(&["nonce", "verify", reg.path(), &id, &s], &sig).0, 2);
    assert!(flow_verify(&reg, &trust, &id, &"b".repeat(64), &sig)
        .1
        .contains("challenge_context_mismatch"));
    let (code, o) = flow_verify(&reg, &trust, &id, &s, &sig);
    assert_eq!(code, 0, "{o}");
    assert!(o.contains("enrolled_subject_matched") && o.contains("\"authorized\":false"));
    assert!(flow_verify(&reg, &trust, &id, &s, &sig)
        .1
        .contains("challenge_not_active"));
}
#[test]
fn certflow_wrong_subject_and_namespace_burn() {
    let (trust, k, ca, user) = empty_setup();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "b".repeat(64);
    let other = k.key("other-subject");
    let bad = cert(&ca, &other, Some(P), "-1m:+5m", &[]);
    let good = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    assert!(flow_verify(
        &reg,
        &trust,
        &id,
        &s,
        &flow_sign(&bad, &id, &s, &n, &d, FLOW_NS)
    )
    .1
    .contains("signature_rejected"));
    assert!(flow_verify(
        &reg,
        &trust,
        &id,
        &s,
        &flow_sign(&good, &id, &s, &n, &d, FLOW_NS)
    )
    .1
    .contains("challenge_not_active"));
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    assert_eq!(
        flow_verify(
            &reg,
            &trust,
            &id,
            &s,
            &flow_sign(&good, &id, &s, &n, &d, gc_passwordless::trust::NAMESPACE)
        )
        .0,
        2
    );
}
#[test]
fn certflow_changed_snapshot_and_revocation() {
    let (trust, k, ca, user) = empty_setup();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "c".repeat(64);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    let sig = flow_sign(&c, &id, &s, &n, &d, FLOW_NS);
    let changed = Temp::new();
    anchor(&changed, &ca);
    let k2 = Temp::new();
    import(&changed, &krl(&k2, &c));
    assert_eq!(flow_verify(&reg, &changed, &id, &s, &sig).0, 2);
    assert!(flow_verify(&reg, &trust, &id, &s, &sig)
        .1
        .contains("challenge_not_active"));
    let (n, d) = flow_issue(&reg, &changed, &id, &s, "120");
    assert_eq!(
        flow_verify(
            &reg,
            &changed,
            &id,
            &s,
            &flow_sign(&c, &id, &s, &n, &d, FLOW_NS)
        )
        .0,
        2
    );
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    assert_eq!(cli(&["device", "revoke", reg.path(), &id], b"").0, 0);
    assert!(flow_verify(
        &reg,
        &trust,
        &id,
        &s,
        &flow_sign(&c, &id, &s, &n, &d, FLOW_NS)
    )
    .1
    .contains("device_revoked"));
    drop(k);
}
#[test]
fn certflow_expiry_and_concurrency() {
    let (trust, _k, ca, user) = empty_setup();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "d".repeat(64);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "1");
    let sig = flow_sign(&c, &id, &s, &n, &d, FLOW_NS);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(flow_verify(&reg, &trust, &id, &s, &sig)
        .1
        .contains("challenge_expired"));
    let (n, d) = flow_issue(&reg, &trust, &id, &s, "120");
    let sig = flow_sign(&c, &id, &s, &n, &d, FLOW_NS);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| flow_verify(&reg, &trust, &id, &s, &sig));
        let b = scope.spawn(|| flow_verify(&reg, &trust, &id, &s, &sig));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(matches!((a.0, b.0), (0, 2) | (2, 0)));
    assert!(flow_verify(&reg, &trust, &id, &s, &sig)
        .1
        .contains("challenge_not_active"));
}

fn revision(d: &Temp) -> (String, u64) {
    let (c, o) = cli(&["trust", "revision", d.path(), P], b"");
    assert_eq!(c, 0, "{o}");
    let mut l = o.lines();
    (
        l.next().unwrap().to_owned(),
        l.next().unwrap().parse().unwrap(),
    )
}
fn successor(old: &Temp, new: &Temp, digest: &str, key: &Path) -> (i32, String) {
    cli(
        &[
            "--json",
            "trust",
            "successor",
            old.path(),
            new.path(),
            P,
            digest,
        ],
        &fs::read(key.with_extension("pub")).unwrap(),
    )
}
#[test]
fn trustsync_additive_revocation_and_prior_preservation() {
    let (old, k, ca, user) = empty_setup();
    let other = k.key("second-subject");
    let third = k.key("third-subject");
    let a = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let b = cert(&ca, &other, Some(P), "-1m:+5m", &[]);
    let c = cert(&ca, &third, Some(P), "-1m:+5m", &[]);
    let sig_a = sign(&a, P, NONCE, gc_passwordless::trust::NAMESPACE);
    let sig_b = sign(&b, P, NONCE, gc_passwordless::trust::NAMESPACE);
    let sig_c = sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE);
    let (digest, v) = revision(&old);
    let before = fs::read(old.0.join("revocations.krl")).unwrap();
    let next = Temp::new();
    let (code, out) = successor(&old, &next, &digest, &user);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"activated\":false"));
    let (d2, v2) = revision(&next);
    assert_ne!(d2, digest);
    assert_eq!(v2, v + 1);
    assert_eq!(check(&next, P, NONCE, &sig_a).0, 2);
    assert_eq!(check(&next, P, NONCE, &sig_b).0, 0);
    let last = Temp::new();
    assert_eq!(successor(&next, &last, &d2, &other).0, 0);
    assert_eq!(revision(&last).1, v + 2);
    assert_eq!(check(&last, P, NONCE, &sig_a).0, 2);
    assert_eq!(check(&last, P, NONCE, &sig_b).0, 2);
    assert_eq!(check(&last, P, NONCE, &sig_c).0, 0);
    assert_eq!(revision(&old), (digest, v));
    assert_eq!(fs::read(old.0.join("revocations.krl")).unwrap(), before);
    assert_eq!(check(&old, P, NONCE, &sig_a).0, 0);
}
#[test]
fn trustsync_stale_digest_nonempty_and_bad_input() {
    let (old, k, _ca, user) = empty_setup();
    let (digest, _) = revision(&old);
    let target = Temp::new();
    assert_eq!(successor(&old, &target, &"a".repeat(64), &user).0, 2);
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
    assert_eq!(
        cli(
            &["trust", "successor", old.path(), target.path(), P, &digest],
            &fs::read(&user).unwrap()
        )
        .0,
        2
    );
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
    assert_eq!(successor(&old, &old, &digest, &user).0, 2);
    let marker = target.0.join(".trust-successor-pending");
    fs::write(&marker, b"interrupted").unwrap();
    assert_eq!(successor(&old, &target, &digest, &user).0, 2);
    assert!(marker.exists());
    assert_eq!(cli(&["trust", "revision", target.path(), P], b"").0, 2);
    let other = k.key("other");
    let dest = Temp::new();
    assert_eq!(successor(&old, &dest, &digest, &other).0, 0);
    let before = revision(&dest);
    assert_eq!(successor(&old, &dest, &digest, &user).0, 2);
    assert_eq!(revision(&dest), before);
}
#[test]
fn trustsync_certflow_snapshot_switch_and_concurrency() {
    let (old, k, ca, user) = empty_setup();
    let other = k.key("other");
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "e".repeat(64);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, d) = flow_issue(&reg, &old, &id, &s, "120");
    let sig = flow_sign(&c, &id, &s, &n, &d, FLOW_NS);
    let target = Temp::new();
    let (digest, _) = revision(&old);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| successor(&old, &target, &digest, &other));
        let b = scope.spawn(|| successor(&old, &target, &digest, &user));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(matches!((a.0, b.0), (0, 2) | (2, 0)));
    assert_eq!(revision(&target).1, revision(&old).1 + 1);
    assert_eq!(flow_verify(&reg, &target, &id, &s, &sig).0, 2);
    assert!(flow_verify(&reg, &old, &id, &s, &sig)
        .1
        .contains("challenge_not_active"));
}

fn auth_init(auth: &Temp, snap: &Temp) -> (String, String, u64) {
    let (d, v) = revision(snap);
    let (c, o) = cli(&["authority", "init", auth.path(), snap.path(), P, &d], b"");
    assert_eq!(c, 0, "{o}");
    let mut l = o.lines();
    let id = l.next().unwrap().to_owned();
    assert_eq!(l.next(), Some(d.as_str()));
    assert_eq!(l.next().unwrap().parse::<u64>().unwrap(), v);
    (id, d, v)
}
fn auth_issue(auth: &Temp, reg: &Temp, snap: &Temp, id: &str, s: &str) -> (String, String, String) {
    let (c, o) = cli(
        &[
            "authority",
            "issue",
            auth.path(),
            reg.path(),
            snap.path(),
            id,
            s,
            "120",
        ],
        b"",
    );
    assert_eq!(c, 0, "{o}");
    let mut l = o.lines();
    (
        l.next().unwrap().into(),
        l.next().unwrap().into(),
        l.next().unwrap().into(),
    )
}
fn auth_sign(c: &Path, id: &str, s: &str, n: &str, d: &str, a: &str) -> Vec<u8> {
    let mut p = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(c)
        .args(["-n", "goreecloud-passwordless-managed-v1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(
            format!("device={id}\nsession={s}\nnonce={n}\ntrust={d}\nauthority={a}\n").as_bytes(),
        )
        .unwrap();
    let o = p.wait_with_output().unwrap();
    assert!(o.status.success());
    o.stdout
}
fn auth_verify(
    auth: &Temp,
    reg: &Temp,
    snap: &Temp,
    id: &str,
    s: &str,
    sig: &[u8],
) -> (i32, String) {
    cli(
        &[
            "--json",
            "authority",
            "verify",
            auth.path(),
            reg.path(),
            snap.path(),
            id,
            s,
        ],
        sig,
    )
}
fn auth_revoke(auth: &Temp, old: &Temp, new: &Temp, d: &str, key: &Path) -> (i32, String) {
    cli(
        &[
            "authority",
            "revoke",
            auth.path(),
            old.path(),
            new.path(),
            d,
        ],
        &fs::read(key.with_extension("pub")).unwrap(),
    )
}
#[test]
fn authority_managed_single_use_and_mode_separation() {
    let (snap, _k, ca, user) = empty_setup();
    let auth = Temp::new();
    let alt = Temp::new();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "a".repeat(64);
    let (a, d, _) = auth_init(&auth, &snap);
    auth_init(&alt, &snap);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, sd, aid) = auth_issue(&auth, &reg, &snap, &id, &s);
    assert_eq!((sd.as_str(), aid.as_str()), (d.as_str(), a.as_str()));
    let sig = auth_sign(&c, &id, &s, &n, &d, &a);
    assert_eq!(flow_verify(&reg, &snap, &id, &s, &sig).0, 2);
    assert_eq!(auth_verify(&alt, &reg, &snap, &id, &s, &sig).0, 2);
    let (code, out) = auth_verify(&auth, &reg, &snap, &id, &s, &sig);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"authorized\":false"));
    assert_eq!(auth_verify(&auth, &reg, &snap, &id, &s, &sig).0, 2);
}
#[test]
fn authority_revocation_switch_and_stale_revision() {
    let (old, k, ca, user) = empty_setup();
    let auth = Temp::new();
    let next = Temp::new();
    let reg = Temp::new();
    let id = flow_enroll(&reg, &user);
    let s = "b".repeat(64);
    let other = k.key("other-revoked");
    let (a, d, v) = auth_init(&auth, &old);
    let c = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let (n, _, _) = auth_issue(&auth, &reg, &old, &id, &s);
    let sig = auth_sign(&c, &id, &s, &n, &d, &a);
    let (code, o) = auth_revoke(&auth, &old, &next, &d, &other);
    assert_eq!(code, 0, "{o}");
    let (d2, v2) = revision(&next);
    assert_eq!(v2, v + 1);
    assert_ne!(d, d2);
    assert_eq!(auth_verify(&auth, &reg, &old, &id, &s, &sig).0, 2);
    assert_eq!(
        cli(
            &[
                "authority",
                "issue",
                auth.path(),
                reg.path(),
                old.path(),
                &id,
                &s,
                "120"
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(auth_verify(&auth, &reg, &next, &id, &s, &sig).0, 2);
    let (n, _, _) = auth_issue(&auth, &reg, &next, &id, &s);
    assert_eq!(
        auth_verify(
            &auth,
            &reg,
            &next,
            &id,
            &s,
            &auth_sign(&c, &id, &s, &n, &d2, &a)
        )
        .0,
        0
    );
    let last = Temp::new();
    assert_eq!(auth_revoke(&auth, &old, &last, &d, &user).0, 2);
    assert_eq!(fs::read_dir(&last.0).unwrap().count(), 0);
    assert_eq!(auth_revoke(&auth, &next, &last, &d2, &user).0, 0);
    let (n, d3, _) = auth_issue(&auth, &reg, &last, &id, &s);
    assert_eq!(
        auth_verify(
            &auth,
            &reg,
            &last,
            &id,
            &s,
            &auth_sign(&c, &id, &s, &n, &d3, &a)
        )
        .0,
        2
    );
}
#[test]
fn authority_concurrent_advance_and_interruption() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let n1 = Temp::new();
    let n2 = Temp::new();
    let other = k.key("other");
    let (_, d, v) = auth_init(&auth, &old);
    let (x, y) = std::thread::scope(|scope| {
        let x = scope.spawn(|| auth_revoke(&auth, &old, &n1, &d, &user));
        let y = scope.spawn(|| auth_revoke(&auth, &old, &n2, &d, &other));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    let (c, o) = cli(&["authority", "status", auth.path()], b"");
    assert_eq!(c, 0);
    assert_eq!(o.lines().last().unwrap().parse::<u64>().unwrap(), v + 1);
    let lock = auth.0.join(".authority-lock");
    fs::write(&lock, b"interrupted").unwrap();
    assert_eq!(cli(&["authority", "status", auth.path()], b"").0, 2);
    assert!(lock.exists());
}

#[test]
fn recovery_trust_and_authority_readonly() {
    let (snap, _k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    auth_init(&auth, &snap);
    for (kind, d, valid) in [("trust", &snap, 2), ("authority", &auth, 1)] {
        let (c, o) = cli(&["--json", "recover", "inspect", kind, d.path()], b"");
        assert_eq!(c, 0, "{o}");
        assert!(o.contains(&format!("\"valid\":{valid}")));
        let marker = d.0.join(if kind == "trust" {
            ".trust-successor-pending"
        } else {
            ".authority-lock"
        });
        fs::write(&marker, b"synthetic-interruption").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        let (c, o) = cli(&["--json", "recover", "inspect", kind, d.path()], b"");
        assert_eq!(c, 2);
        assert!(
            o.contains("operation_present_or_interrupted")
                && o.contains(&format!("\"valid\":{valid}"))
        );
        assert_eq!(fs::read(&marker).unwrap(), b"synthetic-interruption");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), valid + 1);
    }
}

#[test]
fn receipt_trust_and_authority_revision_change() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, digest, _) = auth_init(&auth, &old);
    let receipt = |kind: &str, d: &Temp| {
        let (c, o) = cli(&["recover", "receipt", kind, d.path()], b"");
        assert_eq!(c, 0, "{o}");
        o.trim_end().to_owned()
    };
    let prior = receipt("trust", &old);
    let active = receipt("authority", &auth);
    assert_eq!(auth_revoke(&auth, &old, &next, &digest, &other).0, 0);
    assert_eq!(receipt("trust", &old), prior);
    assert_ne!(receipt("trust", &next), prior);
    assert_ne!(receipt("authority", &auth), active);
    assert_eq!(
        cli(
            &["recover", "compare", "authority", auth.path(), &active],
            b""
        )
        .0,
        2
    );
}

fn ledger_head(d: &Temp) -> (String, u64, usize) {
    let (c, o) = cli(&["ledger", "status", d.path()], b"");
    assert_eq!(c, 0, "{o}");
    let mut lines = o.lines();
    lines.next();
    (
        lines.next().unwrap().into(),
        lines.next().unwrap().parse().unwrap(),
        lines.next().unwrap().parse().unwrap(),
    )
}
fn ledger_init(d: &Temp, auth: &Temp, snap: &Temp) -> String {
    let (c, o) = cli(&["ledger", "init", d.path(), auth.path(), snap.path()], b"");
    assert_eq!(c, 0, "{o}");
    o.lines().nth(1).unwrap().into()
}
#[test]
fn ledger_observed_revision_and_external_head() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, v) = auth_init(&auth, &old);
    let head = ledger_init(&ledger, &auth, &old);
    assert_eq!(ledger_head(&ledger), (head.clone(), v, 1));
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                old.path(),
                &head
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                old.path(),
                &head
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &"f".repeat(64)
            ],
            b""
        )
        .0,
        2
    );
    let (c, o) = cli(
        &[
            "ledger",
            "append",
            ledger.path(),
            auth.path(),
            next.path(),
            &head,
        ],
        b"",
    );
    assert_eq!(c, 0, "{o}");
    let (new, v2, count) = ledger_head(&ledger);
    assert_eq!((v2, count), (v + 1, 2));
    assert_ne!(new, head);
    assert_eq!(cli(&["ledger", "verify", ledger.path(), &new], b"").0, 0);
    assert_eq!(cli(&["ledger", "verify", ledger.path(), &head], b"").0, 2);
    let last = Temp::new();
    assert_eq!(
        auth_revoke(&auth, &next, &last, &revision(&next).0, &user).0,
        0
    );
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                last.path(),
                &new
            ],
            b""
        )
        .0,
        0
    );
}
#[test]
fn trust_continuity_retained_checkpoints_and_active_authority() {
    let (old, keys, _ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let last = Temp::new();
    let other = keys.key("continuity-other");
    let (id, digest, version) = auth_init(&auth, &old);
    let first = ledger_init(&ledger, &auth, &old);
    assert_eq!(auth_revoke(&auth, &old, &next, &digest, &other).0, 0);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &first
            ],
            b""
        )
        .0,
        0
    );
    let (second, _, _) = ledger_head(&ledger);
    let check = |snap: &Temp, authority: &str, prior: &str, current: &str| {
        cli(
            &[
                "--json",
                "ledger",
                "continuity",
                ledger.path(),
                auth.path(),
                snap.path(),
                authority,
                prior,
                current,
            ],
            b"",
        )
    };
    let file = ledger.0.join("trust-ledger.conf");
    let before = fs::read(&file).unwrap();
    let (code, output) = check(&next, &id, &first, &second);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains(r#""status":"trust_continuity_matched""#));
    assert!(output.contains(r#""observed_advances":1"#));
    assert!(output.contains(r#""authorized":false"#));
    assert!(output.contains(r#""freshness_verified":false"#));
    assert!(!output.contains(&id));
    assert!(!output.contains(&first));
    assert!(!output.contains(&second));
    assert_eq!(check(&old, &id, &first, &second).0, 2);
    assert_eq!(check(&next, &"f".repeat(64), &first, &second).0, 2);
    assert_eq!(check(&next, &id, &"f".repeat(64), &second).0, 2);
    assert_eq!(check(&next, &id, &first, &first).0, 2);
    assert_eq!(check(&next, &id, &second, &first).0, 2);
    assert_eq!(check(&next, &id, "bad", &second).0, 2);
    assert_eq!(fs::read(&file).unwrap(), before);
    assert!(!ledger.0.join(".ledger-lock").exists());
    // A valid old ledger no longer matches an advanced active authority.
    assert_eq!(
        auth_revoke(&auth, &next, &last, &revision(&next).0, &user).0,
        0
    );
    assert_eq!(check(&next, &id, &first, &second).0, 2);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                last.path(),
                &second
            ],
            b""
        )
        .0,
        0
    );
    let (third, current_version, _) = ledger_head(&ledger);
    assert_eq!(current_version, version + 2);
    let (code, output) = check(&last, &id, &first, &third);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains(r#""observed_advances":2"#));
    assert_eq!(check(&last, &id, &second, &third).0, 0);
    assert_eq!(check(&last, &id, &first, &second).0, 2);
    // Simulate truncation using only a disposable fixture, never live trust.
    fs::write(&file, &before).unwrap();
    assert_eq!(check(&last, &id, &first, &third).0, 2);
    assert_eq!(fs::read(&file).unwrap(), before);
}

#[test]
fn ledger_tamper_and_truncation() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    let head = ledger_init(&ledger, &auth, &old);
    let file = ledger.0.join("trust-ledger.conf");
    let prior = fs::read(&file).unwrap();
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &head
            ],
            b""
        )
        .0,
        0
    );
    let (new, _, _) = ledger_head(&ledger);
    let full = fs::read(&file).unwrap();
    fs::write(&file, &prior).unwrap();
    assert_eq!(cli(&["ledger", "verify", ledger.path(), &new], b"").0, 2);
    assert_eq!(cli(&["ledger", "verify", ledger.path(), &head], b"").0, 0);
    let mut changed = full;
    let i = changed.len() - 2;
    changed[i] = if changed[i] == b'a' { b'b' } else { b'a' };
    fs::write(&file, &changed).unwrap();
    assert_eq!(cli(&["ledger", "status", ledger.path()], b"").0, 2);
    assert!(ledger.0.join(".ledger-lock").exists());
    assert_eq!(fs::read(&file).unwrap(), changed);
}
#[test]
fn ledger_cross_authority_and_skipped_revision() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let alt = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let last = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    auth_init(&alt, &old);
    let head = ledger_init(&ledger, &auth, &old);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                alt.path(),
                old.path(),
                &head
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    assert_eq!(
        auth_revoke(&auth, &next, &last, &revision(&next).0, &user).0,
        0
    );
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                last.path(),
                &head
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(ledger_head(&ledger).2, 1);
}
#[test]
fn ledger_concurrent_append_and_recovery() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    let head = ledger_init(&ledger, &auth, &old);
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    let run = || {
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &head,
            ],
            b"",
        )
    };
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(run);
        let y = s.spawn(run);
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    assert_eq!(ledger_head(&ledger).2, 2);
    let (c, o) = cli(&["recover", "receipt", "ledger", ledger.path()], b"");
    assert_eq!(c, 0, "{o}");
    let lock = ledger.0.join(".ledger-lock");
    fs::write(&lock, b"interrupted").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&["ledger", "status", ledger.path()], b"").0, 2);
    assert_eq!(
        cli(&["recover", "receipt", "ledger", ledger.path()], b"").0,
        2
    );
    let (c, o) = cli(
        &["--json", "recover", "inspect", "ledger", ledger.path()],
        b"",
    );
    assert_eq!(c, 2);
    assert!(o.contains("operation_present_or_interrupted"));
    assert!(lock.exists());
}

fn fresh_pin(k: &Path) -> String {
    let public = fs::read_to_string(k.with_extension("pub")).unwrap();
    if public.starts_with("ecdsa-") {
        // A P-256 subject can never be a signer or reviewer. Compute the value
        // it would have, so tests can still try to use it as one.
        assert_eq!(cli(&["fresh", "key-id"], public.as_bytes()).0, 2);
        let line: Vec<_> = public.split(' ').take(2).collect();
        let mut child = Command::new("/usr/bin/sha256sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let text = line.join(" ") + "\n";
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        return String::from_utf8(out.stdout).unwrap()[..64].to_owned();
    }
    let (c, o) = cli(
        &["fresh", "key-id"],
        &fs::read(k.with_extension("pub")).unwrap(),
    );
    assert_eq!(c, 0, "{o}");
    o.trim_end().into()
}
fn fresh_payload(k: &Path, m: &str, ns: &str) -> Vec<u8> {
    let mut p = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(k)
        .args(["-n", ns])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(m.as_bytes()).unwrap();
    let o = p.wait_with_output().unwrap();
    assert!(o.status.success());
    let mut out = fs::read(k.with_extension("pub")).unwrap();
    out.extend_from_slice(m.as_bytes());
    out.extend_from_slice(&o.stdout);
    out
}
const FRESH_NS: &str = "goreecloud-passwordless-trustfresh-v1";
fn fresh_prepare(l: &Temp, a: &Temp, s: &Temp, h: &str, n: &str, ttl: &str) -> (i32, String) {
    cli(
        &["fresh", "prepare", l.path(), a.path(), s.path(), h, n, ttl],
        b"",
    )
}
fn fresh_verify(
    l: &Temp,
    a: &Temp,
    s: &Temp,
    h: &str,
    n: &str,
    pin: &str,
    payload: &[u8],
) -> (i32, String) {
    cli(
        &[
            "--json",
            "fresh",
            "verify",
            l.path(),
            a.path(),
            s.path(),
            h,
            n,
            pin,
        ],
        payload,
    )
}
#[test]
fn fresh_signed_checkpoint_pinned_key_and_context() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let signer = k.key("checkpoint-signer");
    let other = k.key("other-signer");
    auth_init(&auth, &snap);
    let head = ledger_init(&ledger, &auth, &snap);
    let nonce = "a".repeat(64);
    let (c, m) = fresh_prepare(&ledger, &auth, &snap, &head, &nonce, "120");
    assert_eq!(c, 0, "{m}");
    let pin = fresh_pin(&signer);
    assert_ne!(pin, fresh_pin(&other));
    let payload = fresh_payload(&signer, &m, FRESH_NS);
    let (c, o) = fresh_verify(&ledger, &auth, &snap, &head, &nonce, &pin, &payload);
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("\"time_window_verified\":true")
            && o.contains("\"authorized\":false")
            && o.contains("\"nonce_consumed\":false")
    );
    // A signed checkpoint is not single-use; a caller must manage nonce freshness.
    assert_eq!(
        fresh_verify(&ledger, &auth, &snap, &head, &nonce, &pin, &payload).0,
        0
    );
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &snap,
            &head,
            &nonce,
            &fresh_pin(&other),
            &payload
        )
        .0,
        2
    );
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &snap,
            &head,
            &"b".repeat(64),
            &pin,
            &payload
        )
        .0,
        2
    );
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &snap,
            &head,
            &nonce,
            &pin,
            &fresh_payload(&other, &m, FRESH_NS)
        )
        .0,
        2
    );
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &snap,
            &head,
            &nonce,
            &pin,
            &fresh_payload(&signer, &m, "wrong-namespace")
        )
        .0,
        2
    );
}
#[test]
fn fresh_time_limits_and_altered_signed_message() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let signer = k.key("checkpoint-signer");
    auth_init(&auth, &snap);
    let head = ledger_init(&ledger, &auth, &snap);
    let nonce = "c".repeat(64);
    let pin = fresh_pin(&signer);
    for ttl in ["0", "301"] {
        assert_eq!(
            fresh_prepare(&ledger, &auth, &snap, &head, &nonce, ttl).0,
            2
        );
    }
    let (c, m) = fresh_prepare(&ledger, &auth, &snap, &head, &nonce, "120");
    assert_eq!(c, 0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let set_time = |issued: u64, expires: u64| {
        let mut l = m.lines().take(6).collect::<Vec<_>>().join("\n");
        l.push_str(&format!("\nissued={issued}\nexpires={expires}\n"));
        l
    };
    for msg in [
        set_time(now - 300, now - 1),
        set_time(now + 120, now + 180),
        set_time(now, now + 301),
        set_time(now, now),
        set_time(now, now - 1),
    ] {
        let (c, o) = fresh_verify(
            &ledger,
            &auth,
            &snap,
            &head,
            &nonce,
            &pin,
            &fresh_payload(&signer, &msg, FRESH_NS),
        );
        assert_eq!(c, 2, "{o}");
        assert!(o.contains("checkpoint_time_rejected"));
    }
    let mut payload = fresh_payload(&signer, &m, FRESH_NS);
    let pos = payload.iter().position(|&b| b == b'\n').unwrap() + 1;
    payload[pos] = b'X';
    assert_eq!(
        fresh_verify(&ledger, &auth, &snap, &head, &nonce, &pin, &payload).0,
        2
    );
    assert_eq!(cli(&["fresh", "key-id"], &fs::read(&signer).unwrap()).0, 2);
}
#[test]
fn fresh_rejects_stale_authority_and_ledger() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let signer = k.key("checkpoint-signer");
    let other = k.key("revoked");
    let (_, d, _) = auth_init(&auth, &old);
    let head = ledger_init(&ledger, &auth, &old);
    let nonce = "d".repeat(64);
    let pin = fresh_pin(&signer);
    let (c, m) = fresh_prepare(&ledger, &auth, &old, &head, &nonce, "120");
    assert_eq!(c, 0);
    let payload = fresh_payload(&signer, &m, FRESH_NS);
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    assert_eq!(
        fresh_verify(&ledger, &auth, &old, &head, &nonce, &pin, &payload).0,
        2
    );
    assert_eq!(
        fresh_prepare(&ledger, &auth, &next, &head, &nonce, "120").0,
        2
    );
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &head
            ],
            b""
        )
        .0,
        0
    );
    let (new, _, _) = ledger_head(&ledger);
    assert_eq!(
        fresh_verify(&ledger, &auth, &next, &new, &nonce, &pin, &payload).0,
        2
    );
    let (c, m2) = fresh_prepare(&ledger, &auth, &next, &new, &nonce, "120");
    assert_eq!(c, 0);
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &next,
            &new,
            &nonce,
            &pin,
            &fresh_payload(&signer, &m2, FRESH_NS)
        )
        .0,
        0
    );
}
#[test]
fn fresh_unsafe_or_interrupted_store_refused() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let signer = k.key("checkpoint-signer");
    auth_init(&auth, &snap);
    let head = ledger_init(&ledger, &auth, &snap);
    let nonce = "e".repeat(64);
    let pin = fresh_pin(&signer);
    let (c, m) = fresh_prepare(&ledger, &auth, &snap, &head, &nonce, "120");
    assert_eq!(c, 0);
    let payload = fresh_payload(&signer, &m, FRESH_NS);
    let lock = auth.0.join(".authority-lock");
    fs::write(&lock, b"interrupted").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        fresh_verify(&ledger, &auth, &snap, &head, &nonce, &pin, &payload).0,
        2
    );
    assert_eq!(fs::read(&lock).unwrap(), b"interrupted");
    assert_eq!(
        fresh_prepare(&ledger, &auth, &snap, &head, &nonce, "120").0,
        2
    );
}

fn guard_issue(
    g: &Temp,
    l: &Temp,
    a: &Temp,
    s: &Temp,
    h: &str,
    pin: &str,
    ttl: &str,
) -> (i32, String) {
    cli(
        &[
            "guard",
            "issue",
            g.path(),
            l.path(),
            a.path(),
            s.path(),
            h,
            pin,
            ttl,
        ],
        b"",
    )
}
fn guard_verify(
    g: &Temp,
    l: &Temp,
    a: &Temp,
    s: &Temp,
    h: &str,
    n: &str,
    payload: &[u8],
) -> (i32, String) {
    cli(
        &[
            "--json",
            "guard",
            "verify",
            g.path(),
            l.path(),
            a.path(),
            s.path(),
            h,
            n,
        ],
        payload,
    )
}
fn guard_nonce(m: &str) -> &str {
    m.lines().nth(5).unwrap().strip_prefix("nonce=").unwrap()
}
const GUARD_NS: &str = "goreecloud-passwordless-freshguard-v1";
#[test]
fn guard_single_use_context_and_replacement() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let g = Temp::new();
    let signer = k.key("checkpoint-signer");
    auth_init(&auth, &snap);
    let h = ledger_init(&ledger, &auth, &snap);
    let pin = fresh_pin(&signer);
    let (c, m) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120");
    assert_eq!(c, 0, "{m}");
    let n = guard_nonce(&m);
    let payload = fresh_payload(&signer, &m, GUARD_NS);
    assert_eq!(
        guard_verify(&g, &ledger, &auth, &snap, &h, &"a".repeat(64), &payload).0,
        2
    );
    assert_eq!(
        guard_verify(&g, &ledger, &auth, &snap, &"b".repeat(64), n, &payload).0,
        2
    );
    assert_eq!(
        fresh_verify(&ledger, &auth, &snap, &h, n, &pin, &payload).0,
        2
    );
    let (c, o) = guard_verify(&g, &ledger, &auth, &snap, &h, n, &payload);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("\"single_use_consumed\":true") && o.contains("\"authorized\":false"));
    assert!(guard_verify(&g, &ledger, &auth, &snap, &h, n, &payload)
        .1
        .contains("guard_challenge_not_active"));
    let (c, m2) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120");
    assert_eq!(c, 0);
    let (c, m3) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120");
    assert_eq!(c, 0);
    assert_ne!(guard_nonce(&m2), guard_nonce(&m3));
    assert_eq!(
        guard_verify(
            &g,
            &ledger,
            &auth,
            &snap,
            &h,
            guard_nonce(&m2),
            &fresh_payload(&signer, &m2, GUARD_NS)
        )
        .0,
        2
    );
    assert_eq!(
        guard_verify(
            &g,
            &ledger,
            &auth,
            &snap,
            &h,
            guard_nonce(&m3),
            &fresh_payload(&signer, &m3, GUARD_NS)
        )
        .0,
        0
    );
}
#[test]
fn guard_bad_attempts_consume_and_exact_message() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let g = Temp::new();
    let signer = k.key("checkpoint-signer");
    let other = k.key("other");
    auth_init(&auth, &snap);
    let h = ledger_init(&ledger, &auth, &snap);
    let pin = fresh_pin(&signer);
    for mode in 0..4 {
        let (c, m) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120");
        assert_eq!(c, 0, "{m}");
        let n = guard_nonce(&m);
        let good = fresh_payload(&signer, &m, GUARD_NS);
        let bad = match mode {
            0 => b"malformed armor".to_vec(),
            1 => fresh_payload(&other, &m, GUARD_NS),
            2 => fresh_payload(&signer, &m, FRESH_NS),
            _ => {
                let old = m
                    .lines()
                    .last()
                    .unwrap()
                    .strip_prefix("expires=")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                let changed = m.replace(
                    &format!("expires={old}\n"),
                    &format!("expires={}\n", old + 1),
                );
                fresh_payload(&signer, &changed, GUARD_NS)
            }
        };
        assert_eq!(guard_verify(&g, &ledger, &auth, &snap, &h, n, &bad).0, 2);
        assert!(guard_verify(&g, &ledger, &auth, &snap, &h, n, &good)
            .1
            .contains("guard_challenge_not_active"));
    }
}
#[test]
fn guard_expiry_concurrency_and_recovery() {
    let (snap, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let g = Temp::new();
    let signer = k.key("checkpoint-signer");
    auth_init(&auth, &snap);
    let h = ledger_init(&ledger, &auth, &snap);
    let pin = fresh_pin(&signer);
    for ttl in ["0", "121"] {
        assert_eq!(guard_issue(&g, &ledger, &auth, &snap, &h, &pin, ttl).0, 2);
    }
    let (c, m) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "1");
    assert_eq!(c, 0, "{m}");
    let n = guard_nonce(&m);
    let sig = fresh_payload(&signer, &m, GUARD_NS);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(guard_verify(&g, &ledger, &auth, &snap, &h, n, &sig)
        .1
        .contains("guard_challenge_expired"));
    let (c, m) = guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120");
    assert_eq!(c, 0);
    let n = guard_nonce(&m);
    let sig = fresh_payload(&signer, &m, GUARD_NS);
    let receipt = || {
        let (c, o) = cli(&["recover", "receipt", "freshguard", g.path()], b"");
        assert_eq!(c, 0, "{o}");
        o
    };
    let before = receipt();
    let run = || guard_verify(&g, &ledger, &auth, &snap, &h, n, &sig);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(run);
        let y = s.spawn(run);
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    assert_ne!(receipt(), before);
    let lock = g.0.join(".freshguard-lock");
    fs::write(&lock, b"interrupted").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(guard_issue(&g, &ledger, &auth, &snap, &h, &pin, "120").0, 2);
    assert_eq!(
        cli(&["recover", "receipt", "freshguard", g.path()], b"").0,
        2
    );
    assert!(cli(
        &["--json", "recover", "inspect", "freshguard", g.path()],
        b""
    )
    .1
    .contains("operation_present_or_interrupted"));
    assert!(lock.exists());
}
#[test]
fn guard_stale_revision_and_boot_mismatch() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let g = Temp::new();
    let next = Temp::new();
    let signer = k.key("checkpoint-signer");
    let other = k.key("revoked");
    let (_, d, _) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    let pin = fresh_pin(&signer);
    let (c, m) = guard_issue(&g, &ledger, &auth, &old, &h, &pin, "120");
    assert_eq!(c, 0);
    let n = guard_nonce(&m);
    let sig = fresh_payload(&signer, &m, GUARD_NS);
    let file = g.0.join("freshguard.conf");
    let orig = fs::read_to_string(&file).unwrap();
    let boot = orig.lines().nth(2).unwrap();
    let substitute = if boot == "boot=00000000-0000-0000-0000-000000000000" {
        "boot=11111111-1111-1111-1111-111111111111"
    } else {
        "boot=00000000-0000-0000-0000-000000000000"
    };
    fs::write(&file, orig.replace(boot, substitute)).unwrap();
    assert!(guard_verify(&g, &ledger, &auth, &old, &h, n, &sig)
        .1
        .contains("guard_challenge_expired"));
    let (c, m) = guard_issue(&g, &ledger, &auth, &old, &h, &pin, "120");
    assert_eq!(c, 0);
    let n = guard_nonce(&m);
    let sig = fresh_payload(&signer, &m, GUARD_NS);
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    assert_eq!(guard_verify(&g, &ledger, &auth, &old, &h, n, &sig).0, 2);
    assert!(guard_verify(&g, &ledger, &auth, &old, &h, n, &sig)
        .1
        .contains("guard_challenge_not_active"));
    assert_eq!(guard_issue(&g, &ledger, &auth, &next, &h, &pin, "120").0, 2);
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &h
            ],
            b""
        )
        .0,
        0
    );
    let (new, _, _) = ledger_head(&ledger);
    let (c, m) = guard_issue(&g, &ledger, &auth, &next, &new, &pin, "120");
    assert_eq!(c, 0);
    assert_eq!(
        guard_verify(
            &g,
            &ledger,
            &auth,
            &next,
            &new,
            guard_nonce(&m),
            &fresh_payload(&signer, &m, GUARD_NS)
        )
        .0,
        0
    );
}

fn coordinated_revoke(
    l: &Temp,
    a: &Temp,
    old: &Temp,
    new: &Temp,
    h: &str,
    d: &str,
    key: &Path,
) -> (i32, String) {
    cli(
        &[
            "ledger",
            "revoke",
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            h,
            d,
        ],
        &fs::read(key.with_extension("pub")).unwrap(),
    )
}
#[test]
fn coordinated_revoke_preserves_history_and_checkpoint_context() {
    let (old, k, ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let last = Temp::new();
    let other = k.key("other-revoked");
    let signer = k.key("checkpoint-signer");
    let (_, d, v) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    let prior = fs::read(old.0.join("revocations.krl")).unwrap();
    let (c, o) = coordinated_revoke(&ledger, &auth, &old, &next, &h, &d, &other);
    assert_eq!(c, 0, "{o}");
    let (h2, v2, count) = ledger_head(&ledger);
    assert_eq!((v2, count), (v + 1, 2));
    assert_ne!(h, h2);
    let (d2, _) = revision(&next);
    assert_eq!(fs::read(old.0.join("revocations.krl")).unwrap(), prior);
    assert_eq!(cli(&["ledger", "verify", ledger.path(), &h2], b"").0, 0);
    let n = "a".repeat(64);
    assert_eq!(fresh_prepare(&ledger, &auth, &old, &h, &n, "120").0, 2);
    let (c, m) = fresh_prepare(&ledger, &auth, &next, &h2, &n, "120");
    assert_eq!(c, 0, "{m}");
    assert_eq!(
        fresh_verify(
            &ledger,
            &auth,
            &next,
            &h2,
            &n,
            &fresh_pin(&signer),
            &fresh_payload(&signer, &m, FRESH_NS)
        )
        .0,
        0
    );
    let cert = cert(&ca, &user, Some(P), "-1m:+5m", &[]);
    let sig = sign(&cert, P, NONCE, gc_passwordless::trust::NAMESPACE);
    assert_eq!(check(&next, P, NONCE, &sig).0, 0);
    assert_eq!(
        coordinated_revoke(&ledger, &auth, &next, &last, &h2, &d2, &user).0,
        0
    );
    let (h3, v3, c3) = ledger_head(&ledger);
    assert_eq!((v3, c3), (v + 2, 3));
    assert_ne!(h3, h2);
    assert_eq!(check(&last, P, NONCE, &sig).0, 2);
    assert_eq!(check(&old, P, NONCE, &sig).0, 0);
}
#[test]
fn coordinated_revoke_conflicts_leave_destination_empty() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let alt = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, v) = auth_init(&auth, &old);
    auth_init(&alt, &old);
    let h = ledger_init(&ledger, &auth, &old);
    for (a, head, digest) in [
        (&auth, "f".repeat(64), d.clone()),
        (&auth, h.clone(), "e".repeat(64)),
        (&alt, h.clone(), d.clone()),
    ] {
        assert_eq!(
            coordinated_revoke(&ledger, a, &old, &next, &head, &digest, &user).0,
            2
        );
        assert_eq!(fs::read_dir(&next.0).unwrap().count(), 0);
        assert_eq!(ledger_head(&ledger), (h.clone(), v, 1));
    }
    let occupied = next.0.join("occupied");
    fs::write(&occupied, b"preserve").unwrap();
    assert_eq!(
        coordinated_revoke(&ledger, &auth, &old, &next, &h, &d, &user).0,
        2
    );
    assert_eq!(fs::read(&occupied).unwrap(), b"preserve");
    assert_eq!(ledger_head(&ledger), (h.clone(), v, 1));
    let unmanaged = Temp::new();
    assert_eq!(auth_revoke(&auth, &old, &unmanaged, &d, &other).0, 0);
    let target = Temp::new();
    assert_eq!(
        coordinated_revoke(
            &ledger,
            &auth,
            &unmanaged,
            &target,
            &h,
            &revision(&unmanaged).0,
            &user
        )
        .0,
        2
    );
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
    assert_eq!(ledger_head(&ledger), (h, v, 1));
}
#[test]
fn coordinated_revoke_concurrent_single_winner_and_retained_lock() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let n1 = Temp::new();
    let n2 = Temp::new();
    let other = k.key("other");
    let (_, d, v) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| coordinated_revoke(&ledger, &auth, &old, &n1, &h, &d, &user));
        let y = s.spawn(|| coordinated_revoke(&ledger, &auth, &old, &n2, &h, &d, &other));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    let (h2, v2, c) = ledger_head(&ledger);
    assert_eq!((v2, c), (v + 1, 2));
    let (active, unused) = if x.0 == 0 { (&n1, &n2) } else { (&n2, &n1) };
    assert_eq!(fs::read_dir(&unused.0).unwrap().count(), 0);
    let lock = auth.0.join(".authority-lock");
    fs::write(&lock, b"interrupted").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        coordinated_revoke(
            &ledger,
            &auth,
            active,
            unused,
            &h2,
            &revision(active).0,
            &other
        )
        .0,
        2
    );
    assert_eq!(fs::read(&lock).unwrap(), b"interrupted");
    assert_eq!(ledger_head(&ledger).0, h2);
}

fn reconcile(l: &Temp, a: &Temp, old: &Temp, new: &Temp, h: &str) -> (i32, String) {
    cli(
        &[
            "--json",
            "recover",
            "reconcile",
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            h,
        ],
        b"",
    )
}
#[test]
fn reconcile_staged_and_aligned_revisions() {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let staged = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    let (c, o) = reconcile(&ledger, &auth, &old, &staged, &h);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("prior_aligned") && o.contains("\"repair_authorized\":false"));
    assert_eq!(successor(&old, &staged, &d, &other).0, 0);
    let (c, o) = reconcile(&ledger, &auth, &old, &staged, &h);
    assert_eq!(c, 2);
    assert!(
        o.contains("successor_staged_unrecorded")
            && o.contains("\"additive_revocation_verified\":false")
    );
    assert_eq!(
        coordinated_revoke(&ledger, &auth, &old, &next, &h, &d, &user).0,
        0
    );
    let (c, o) = reconcile(&ledger, &auth, &old, &next, &h);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("successor_aligned"));
    let (c, o) = reconcile(&ledger, &auth, &old, &staged, &h);
    assert_eq!(c, 2);
    assert!(o.contains("context_mismatch"));
    assert_eq!(reconcile(&ledger, &auth, &old, &next, &"f".repeat(64)).0, 2);
}
#[test]
fn reconcile_authority_ahead_and_obstructed_alignment() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    assert_eq!(auth_revoke(&auth, &old, &next, &d, &other).0, 0);
    let (c, o) = reconcile(&ledger, &auth, &old, &next, &h);
    assert_eq!(c, 2);
    assert!(o.contains("authority_ahead"));
    assert_eq!(
        cli(
            &[
                "ledger",
                "append",
                ledger.path(),
                auth.path(),
                next.path(),
                &h
            ],
            b""
        )
        .0,
        0
    );
    let file = auth.0.join("authority.conf");
    let before = fs::read(&file).unwrap();
    let marker = auth.0.join(".authority-lock");
    fs::write(&marker, b"private-marker-evidence").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    let (c, o) = reconcile(&ledger, &auth, &old, &next, &h);
    assert_eq!(c, 2);
    assert!(
        o.contains("successor_aligned")
            && o.contains("\"authority_marker\":true")
            && !o.contains("private-marker-evidence")
    );
    assert_eq!(fs::read(&marker).unwrap(), b"private-marker-evidence");
    assert_eq!(fs::read(&file).unwrap(), before);
}
#[test]
fn reconcile_unsafe_incomplete_and_cross_authority_refused() {
    let (old, k, _ca, _user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let alt = Temp::new();
    let other = k.key("other");
    let (_, d, _) = auth_init(&auth, &old);
    auth_init(&alt, &old);
    let h = ledger_init(&ledger, &auth, &old);
    assert_eq!(reconcile(&ledger, &alt, &old, &next, &h).0, 2);
    assert_eq!(reconcile(&ledger, &auth, &old, &old, &h).0, 2);
    let occupied = next.0.join("unexpected-private-name");
    fs::write(&occupied, b"private evidence").unwrap();
    let (c, o) = reconcile(&ledger, &auth, &old, &next, &h);
    assert_eq!(c, 2);
    assert!(o.contains("reconciliation_refused") && !o.contains("unexpected-private-name"));
    fs::remove_file(&occupied).unwrap();
    assert_eq!(successor(&old, &next, &d, &other).0, 0);
    let marker = ledger.0.join(".ledger-lock");
    symlink(&occupied, &marker).unwrap();
    assert_eq!(reconcile(&ledger, &auth, &old, &next, &h).0, 2);
    assert!(fs::symlink_metadata(&marker)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&marker).unwrap();
    let stage = ledger.0.join(format!(".ledger-stage-{}", "a".repeat(64)));
    fs::write(&stage, b"private stage").unwrap();
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(reconcile(&ledger, &auth, &old, &next, &h).0, 2);
    assert_eq!(fs::read(&stage).unwrap(), b"private stage");
}

fn prove_delta(old: &Temp, new: &Temp, od: &str, nd: &str, key: &Path) -> (i32, String) {
    cli(
        &[
            "--json",
            "trust",
            "prove",
            old.path(),
            new.path(),
            P,
            od,
            nd,
        ],
        &fs::read(key.with_extension("pub")).unwrap(),
    )
}
fn fixture_krl_version(d: &Temp, version: u64, source: &Path, ca: Option<&Path>) -> Vec<u8> {
    let target = d.0.join("versioned.krl");
    let mut c = Command::new("/usr/bin/ssh-keygen");
    c.args(["-q", "-k", "-z", &version.to_string(), "-f"])
        .arg(&target);
    if let Some(ca) = ca {
        c.arg("-s").arg(ca);
    }
    assert!(c.arg(source).status().unwrap().success());
    let bytes = fs::read(&target).unwrap();
    fs::remove_file(target).unwrap();
    bytes
}
#[test]
fn trustproof_exact_single_addition_and_preservation() {
    let (old, k, _ca, user) = empty_setup();
    let next = Temp::new();
    let last = Temp::new();
    let other = k.key("other");
    let (d, v) = revision(&old);
    assert_eq!(successor(&old, &next, &d, &user).0, 0);
    let (d2, _) = revision(&next);
    let (c, o) = prove_delta(&old, &next, &d, &d2, &user);
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("\"old_count\":0")
            && o.contains("\"new_count\":1")
            && o.contains("\"additive_revocation_verified\":true")
            && o.contains("\"repair_authorized\":false")
    );
    let before = fs::read(next.0.join("revocations.krl")).unwrap();
    assert_eq!(successor(&next, &last, &d2, &other).0, 0);
    let (d3, v3) = revision(&last);
    assert_eq!(v3, v + 2);
    let (c, o) = prove_delta(&next, &last, &d2, &d3, &other);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("\"old_count\":1") && o.contains("\"new_count\":2"));
    assert_eq!(prove_delta(&next, &last, &d2, &d3, &user).0, 2);
    assert_eq!(prove_delta(&next, &last, &"a".repeat(64), &d3, &other).0, 2);
    assert_eq!(prove_delta(&next, &last, &d2, &"b".repeat(64), &other).0, 2);
    assert_eq!(fs::read(next.0.join("revocations.krl")).unwrap(), before);
    assert_eq!(fs::read_dir(&next.0).unwrap().count(), 2);
}
#[test]
fn trustproof_rejects_removal_extra_and_noop() {
    let (empty, k, ca, user) = empty_setup();
    let prior = Temp::new();
    let other = k.key("other");
    let third = k.key("third");
    assert_eq!(successor(&empty, &prior, &revision(&empty).0, &user).0, 0);
    let (d, v) = revision(&prior);
    let malicious = Temp::new();
    anchor(&malicious, &ca);
    import(
        &malicious,
        &fixture_krl_version(&k, v + 1, &other.with_extension("pub"), None),
    );
    assert_eq!(
        prove_delta(&prior, &malicious, &d, &revision(&malicious).0, &other).0,
        2
    );
    let no_op = Temp::new();
    anchor(&no_op, &ca);
    import(
        &no_op,
        &fixture_krl_version(&k, v + 1, &user.with_extension("pub"), None),
    );
    assert_eq!(
        prove_delta(&prior, &no_op, &d, &revision(&no_op).0, &user).0,
        2
    );
    let multi = Temp::new();
    let list = k.0.join("list.pub");
    let mut bytes = Vec::new();
    for key in [&user, &other, &third] {
        bytes.extend(fs::read(key.with_extension("pub")).unwrap());
    }
    fs::write(&list, bytes).unwrap();
    anchor(&multi, &ca);
    import(&multi, &fixture_krl_version(&k, v + 1, &list, None));
    assert_eq!(
        prove_delta(&prior, &multi, &d, &revision(&multi).0, &other).0,
        2
    );
}
#[test]
fn trustproof_unsupported_sections_and_unsafe_context() {
    let (old, k, ca, user) = empty_setup();
    let other = k.key("other");
    let candidate = Temp::new();
    let (d, v) = revision(&old);
    anchor(&candidate, &ca);
    let serials = k.0.join("serials");
    fs::write(&serials, b"serial: 7\n").unwrap();
    import(
        &candidate,
        &fixture_krl_version(&k, v + 1, &serials, Some(&ca.with_extension("pub"))),
    );
    assert_eq!(
        prove_delta(&old, &candidate, &d, &revision(&candidate).0, &user).0,
        2
    );
    let next = Temp::new();
    assert_eq!(successor(&old, &next, &d, &user).0, 0);
    let (d2, _) = revision(&next);
    assert_eq!(prove_delta(&old, &old, &d, &d, &user).0, 2);
    let alt = Temp::new();
    anchor(&alt, &other);
    import(&alt, &fs::read(next.0.join("revocations.krl")).unwrap());
    assert_eq!(prove_delta(&old, &alt, &d, &revision(&alt).0, &user).0, 2);
    let marker = next.0.join(".trust-successor-pending");
    fs::write(&marker, b"interruption").unwrap();
    assert_eq!(prove_delta(&old, &next, &d, &d2, &user).0, 2);
    assert_eq!(fs::read(&marker).unwrap(), b"interruption");
}

fn approve_fixture() -> (
    Temp,
    Temp,
    Temp,
    Temp,
    Temp,
    PathBuf,
    PathBuf,
    String,
    String,
    String,
) {
    let (old, k, _ca, user) = empty_setup();
    let auth = Temp::new();
    let ledger = Temp::new();
    let next = Temp::new();
    let signer = k.key("approver");
    let (_, od, _) = auth_init(&auth, &old);
    let h = ledger_init(&ledger, &auth, &old);
    let authority_file = auth.0.join("authority.conf");
    let prior = fs::read(&authority_file).unwrap();
    assert_eq!(
        coordinated_revoke(&ledger, &auth, &old, &next, &h, &od, &user).0,
        0
    );
    let (nd, _) = revision(&next);
    // Reconstruct the same ledger-ahead state as the injected failure unit test.
    fs::write(authority_file, prior).unwrap();
    for f in [
        auth.0.join(".authority-lock"),
        ledger.0.join(".ledger-lock"),
    ] {
        fs::write(&f, b"fixture interrupted").unwrap();
        fs::set_permissions(f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (old, k, auth, ledger, next, user, signer, h, od, nd)
}
const APPROVE_NS: &str = "goreecloud-passwordless-recoveryapprove-v1";
#[test]
fn recoveryapprove_signed_review_and_context() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let n = "a".repeat(64);
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let args = [
        "recover",
        "prepare",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &n,
        "120",
    ];
    let (c, m) = cli(&args, &key);
    assert_eq!(c, 0, "{m}");
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, APPROVE_NS));
    let verify = [
        "--json",
        "recover",
        "verify",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &n,
        &pin,
    ];
    let (c, o) = cli(&verify, &payload);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("\"signature_verified\":true") && o.contains("\"repair_authorized\":false"));
    assert_eq!(cli(&verify, &payload).0, 0); // review evidence, not single-use
    let mut wrong = verify;
    wrong[10] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(cli(&wrong, &payload).0, 2);
    let mut wrong = verify;
    wrong[11] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(cli(&wrong, &payload).0, 2);
    assert_eq!(
        fs::read(a.0.join(".authority-lock")).unwrap(),
        b"fixture interrupted"
    );
    assert_eq!(
        fs::read(l.0.join(".ledger-lock")).unwrap(),
        b"fixture interrupted"
    );
}
#[test]
fn recoveryapprove_changed_markers_and_wrong_signature() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let n = "b".repeat(64);
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let (c, m) = cli(
        &[
            "recover",
            "prepare",
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            &h,
            &od,
            &nd,
            &n,
            "120",
        ],
        &key,
    );
    assert_eq!(c, 0, "{m}");
    let args = [
        "recover",
        "verify",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &n,
        &pin,
    ];
    let mut bad = key.clone();
    bad.extend(fresh_payload(&signer, &m, FRESH_NS));
    assert_eq!(cli(&args, &bad).0, 2);
    let mut wrong = key.clone();
    wrong.extend(fresh_payload(&k.key("wrong"), &m, APPROVE_NS));
    assert_eq!(cli(&args, &wrong).0, 2);
    let mut good = key.clone();
    good.extend(fresh_payload(&signer, &m, APPROVE_NS));
    fs::write(a.0.join(".authority-lock"), b"changed evidence").unwrap();
    assert_eq!(cli(&args, &good).0, 2);
    fs::remove_file(a.0.join(".authority-lock")).unwrap();
    assert_eq!(
        cli(
            &[
                "recover",
                "prepare",
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                &n,
                "120"
            ],
            &key
        )
        .0,
        2
    );
}
#[test]
fn recoveryapprove_refuses_unapproved_key_and_time() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let n = "c".repeat(64);
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let args = [
        "recover",
        "prepare",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &n,
        "120",
    ];
    assert_eq!(
        cli(
            &args,
            &fs::read(k.key("other").with_extension("pub")).unwrap()
        )
        .0,
        2
    );
    for ttl in ["0", "121"] {
        let mut invalid = args;
        invalid[10] = ttl;
        assert_eq!(cli(&invalid, &key).0, 2);
    }
    let (c, m) = cli(&args, &key);
    assert_eq!(c, 0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let prefix = m.lines().take(4).collect::<Vec<_>>().join("\n");
    for (i, e) in [(now - 120, now - 1), (now + 10, now + 20), (now, now + 121)] {
        let mut payload = key.clone();
        payload.extend(fresh_payload(
            &signer,
            &format!("{prefix}\nissued={i}\nexpires={e}\n"),
            APPROVE_NS,
        ));
        assert_eq!(
            cli(
                &[
                    "recover",
                    "verify",
                    l.path(),
                    a.path(),
                    old.path(),
                    new.path(),
                    &h,
                    &od,
                    &nd,
                    &n,
                    &pin
                ],
                &payload
            )
            .0,
            2
        );
    }
}

const TOKEN_NS: &str = "goreecloud-passwordless-recoverytoken-v1";
fn token_nonce(m: &str) -> &str {
    m.lines().nth(3).unwrap().strip_prefix("nonce=").unwrap()
}
#[test]
fn recoverytoken_single_use_and_namespace() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0, "{m}");
    let n = token_nonce(&m);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    let verify = [
        "--json",
        "recover",
        "token-verify",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        n,
    ];
    let mut wrong = verify;
    wrong[11] = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(cli(&wrong, &payload).0, 2);
    assert_eq!(
        cli(
            &[
                "recover",
                "verify",
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                n,
                &pin
            ],
            &payload
        )
        .0,
        2
    );
    let (c, o) = cli(&verify, &payload);
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("\"single_use_consumed\":true") && o.contains("\"repair_authorized\":false")
    );
    assert!(cli(&verify, &payload)
        .1
        .contains("guard_challenge_not_active"));
    assert_eq!(
        fs::read(a.0.join(".authority-lock")).unwrap(),
        b"fixture interrupted"
    );
    assert_eq!(
        fs::read(l.0.join(".ledger-lock")).unwrap(),
        b"fixture interrupted"
    );
    let (c, m2) = cli(&issue, &key);
    assert_eq!(c, 0);
    let (c, m3) = cli(&issue, &key);
    assert_eq!(c, 0);
    assert_ne!(token_nonce(&m2), token_nonce(&m3));
    let mut prior = verify;
    prior[11] = token_nonce(&m2);
    let mut old_payload = key.clone();
    old_payload.extend(fresh_payload(&signer, &m2, TOKEN_NS));
    assert_eq!(cli(&prior, &old_payload).0, 2);
    let mut current = verify;
    current[11] = token_nonce(&m3);
    let mut p = key.clone();
    p.extend(fresh_payload(&signer, &m3, TOKEN_NS));
    assert_eq!(cli(&current, &p).0, 0);
}
#[test]
fn recoverytoken_invalid_attempts_and_exact_statement() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let mut bad_issue = issue;
    let revoked_pin = fresh_pin(&user);
    bad_issue[10] = &revoked_pin;
    assert_eq!(cli(&bad_issue, &key).0, 2);
    let wrong_signer = k.key("another-approver");
    for mode in 0..4 {
        let (c, m) = cli(&issue, &key);
        assert_eq!(c, 0);
        let n = token_nonce(&m);
        let verify = [
            "--json",
            "recover",
            "token-verify",
            t.path(),
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            &h,
            &od,
            &nd,
            n,
        ];
        let mut good = key.clone();
        good.extend(fresh_payload(&signer, &m, TOKEN_NS));
        let mut bad = key.clone();
        match mode {
            0 => bad.extend(b"invalid"),
            1 => bad.extend(fresh_payload(&wrong_signer, &m, TOKEN_NS)),
            2 => bad.extend(fresh_payload(&signer, &m, APPROVE_NS)),
            _ => {
                let expires = m
                    .lines()
                    .last()
                    .unwrap()
                    .strip_prefix("expires=")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                let altered = m.replace(
                    &format!("expires={expires}\n"),
                    &format!("expires={}\n", expires - 1),
                );
                bad.extend(fresh_payload(&signer, &altered, TOKEN_NS));
            }
        }
        assert_eq!(cli(&verify, &bad).0, 2);
        assert!(cli(&verify, &good).1.contains("guard_challenge_not_active"));
    }
}
#[test]
fn recoverytoken_concurrent_and_recovery_evidence() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0);
    let n = token_nonce(&m);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    let verify = [
        "--json",
        "recover",
        "token-verify",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        n,
    ];
    let receipt = || {
        let (c, o) = cli(&["recover", "receipt", "recoverytoken", t.path()], b"");
        assert_eq!(c, 0, "{o}");
        o
    };
    let before = receipt();
    let run = || cli(&verify, &payload);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(run);
        let y = s.spawn(run);
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    assert_ne!(receipt(), before);
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    let mut verify = verify;
    verify[11] = token_nonce(&m);
    fs::write(a.0.join(".authority-lock"), b"changed marker").unwrap();
    assert_eq!(cli(&verify, &payload).0, 2);
    assert!(cli(&verify, &payload)
        .1
        .contains("guard_challenge_not_active"));
    let marker = t.0.join(".recoverytoken-lock");
    fs::write(&marker, b"interrupted").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&issue, &key).0, 2);
    assert_eq!(
        cli(&["recover", "receipt", "recoverytoken", t.path()], b"").0,
        2
    );
    assert!(cli(
        &["--json", "recover", "inspect", "recoverytoken", t.path()],
        b""
    )
    .1
    .contains("operation_present_or_interrupted"));
    assert!(marker.exists());
}
#[test]
fn recoverytoken_expired_and_boot_mismatch() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let mut issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    for ttl in ["0", "121"] {
        issue[11] = ttl;
        assert_eq!(cli(&issue, &key).0, 2);
    }
    issue[11] = "1";
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0, "{m}");
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    let mut verify = [
        "--json",
        "recover",
        "token-verify",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        token_nonce(&m),
    ];
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(cli(&verify, &payload).1.contains("guard_challenge_expired"));
    issue[11] = "120";
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    verify[11] = token_nonce(&m);
    let file = t.0.join("recoverytoken.conf");
    let orig = fs::read_to_string(&file).unwrap();
    let boot = orig.lines().find(|s| s.starts_with("boot=")).unwrap();
    let sub = if boot == "boot=00000000-0000-0000-0000-000000000000" {
        "boot=11111111-1111-1111-1111-111111111111"
    } else {
        "boot=00000000-0000-0000-0000-000000000000"
    };
    fs::write(&file, orig.replace(boot, sub)).unwrap();
    assert!(cli(&verify, &payload).1.contains("guard_challenge_expired"));
}

#[test]
fn recoveryjournal_records_outcomes_and_legacy_state() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0, "{m}");
    let file = t.0.join("recoverytoken.conf");
    // Simulate existing PR21 active record: the new binary accepts legacy
    // state and creates history only for the observed active challenge.
    let bytes = fs::read_to_string(&file).unwrap();
    fs::write(&file, bytes.split_once("state\n").unwrap().1).unwrap();
    let (c, m2) = cli(&issue, &key);
    assert_eq!(c, 0, "{m2}");
    let status = || {
        let (c, o) = cli(&["--json", "recover", "token-status", t.path()], b"");
        assert_eq!(c, 0, "{o}");
        o
    };
    let o = status();
    assert!(
        o.contains("\"entries\":2")
            && o.contains("\"superseded\":1")
            && o.contains("\"latest\":\"active\"")
    );
    assert!(!o.contains(token_nonce(&m)) && !o.contains(&pin));
    let verify = [
        "recover",
        "token-verify",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        token_nonce(&m2),
    ];
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m2, TOKEN_NS));
    assert_eq!(cli(&verify, &payload).0, 0);
    let o = status();
    assert!(o.contains("\"verified\":1") && o.contains("\"latest\":\"verified\""));
    let (c, m3) = cli(&issue, &key);
    assert_eq!(c, 0);
    let mut verify = verify;
    verify[10] = token_nonce(&m3);
    assert_eq!(cli(&verify, b"invalid").0, 2);
    let o = status();
    assert!(
        o.contains("\"entries\":3") && o.contains("\"rejected\":1") && o.contains("\"verified\":1")
    );
}
#[test]
fn recoveryjournal_pending_and_capacity_fail_closed() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0);
    let file = t.0.join("recoverytoken.conf");
    let orig = fs::read_to_string(&file).unwrap();
    // Model an interruption after durable consumption and before outcome write.
    let history = orig
        .split_once("state\n")
        .unwrap()
        .0
        .replace(" active\n", " consumed_pending\n");
    let pending = format!("{history}state\nschema=1\ninactive=true\n");
    fs::write(&file, &pending).unwrap();
    let (c, o) = cli(&["--json", "recover", "token-status", t.path()], b"");
    assert_eq!(c, 2, "{o}");
    assert!(o.contains("consumed_pending"));
    assert_eq!(
        cli(&["recover", "receipt", "recoverytoken", t.path()], b"").0,
        2
    );
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                t.path(),
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m)
            ],
            &payload
        )
        .0,
        2
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), pending);
    assert!(t.0.join(".recoverytoken-lock").exists());
    // Separate synthetic full journal; no existing production evidence modified.
    let full = Temp::new();
    let mut bytes = String::from("recovery-journal=1\n");
    for i in 0..64 {
        bytes.push_str(&format!(
            "entry={i:064x} {} {} rejected\n",
            "a".repeat(64),
            pin
        ));
    }
    bytes.push_str("state\nschema=1\ninactive=true\n");
    let f = full.0.join("recoverytoken.conf");
    fs::write(&f, &bytes).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    let mut issue = issue;
    issue[2] = full.path();
    assert_eq!(cli(&issue, &key).0, 2);
    assert_eq!(fs::read_to_string(&f).unwrap(), bytes);
    assert!(!full.0.join(".recoverytoken-lock").exists());
}
#[test]
fn recoveryreview_rejects_prior_revoked_reviewer_and_ca() {
    let (empty, k, ca, user) = empty_setup();
    let old = Temp::new();
    let next = Temp::new();
    let a = Temp::new();
    let l = Temp::new();
    let reviewer = k.key("prior-revoked");
    assert_eq!(successor(&empty, &old, &revision(&empty).0, &reviewer).0, 0);
    let (_, od, _) = auth_init(&a, &old);
    let h = ledger_init(&l, &a, &old);
    let file = a.0.join("authority.conf");
    let original = fs::read(&file).unwrap();
    assert_eq!(coordinated_revoke(&l, &a, &old, &next, &h, &od, &user).0, 0);
    let (nd, _) = revision(&next);
    fs::write(file, original).unwrap();
    for f in [a.0.join(".authority-lock"), l.0.join(".ledger-lock")] {
        fs::write(&f, b"fixture").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let key = fs::read(user.with_extension("pub")).unwrap();
    let n = "d".repeat(64);
    let (c, m) = cli(
        &[
            "recover",
            "prepare",
            l.path(),
            a.path(),
            old.path(),
            next.path(),
            &h,
            &od,
            &nd,
            &n,
            "120",
        ],
        &key,
    );
    assert_eq!(c, 0, "{m}");
    for signer in [&reviewer, &ca, &user] {
        let pin = fresh_pin(signer);
        let mut p = key.clone();
        p.extend(fresh_payload(signer, &m, APPROVE_NS));
        assert_eq!(
            cli(
                &[
                    "recover",
                    "verify",
                    l.path(),
                    a.path(),
                    old.path(),
                    next.path(),
                    &h,
                    &od,
                    &nd,
                    &n,
                    &pin
                ],
                &p
            )
            .0,
            2
        );
    }
    let t = Temp::new();
    let pin = fresh_pin(&reviewer);
    let (c, m) = cli(
        &[
            "recover",
            "token-issue",
            t.path(),
            l.path(),
            a.path(),
            old.path(),
            next.path(),
            &h,
            &od,
            &nd,
            &pin,
            "120",
        ],
        &key,
    );
    assert_eq!(c, 0);
    let mut p = key.clone();
    p.extend(fresh_payload(&reviewer, &m, TOKEN_NS));
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                t.path(),
                l.path(),
                a.path(),
                old.path(),
                next.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m)
            ],
            &p
        )
        .0,
        2
    );
    assert!(cli(&["--json", "recover", "token-status", t.path()], b"")
        .1
        .contains("\"rejected\":1"));
}

#[test]
fn journal_review_requires_prior_receipt_and_preserves_terminal_history() {
    let old = Temp::new();
    let current = Temp::new();
    let entry = |nonce: &str, state: &str| {
        format!(
            "entry={} {} {} {}\n",
            nonce.repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            state
        )
    };
    let record =
        |entries: String| format!("recovery-journal=1\n{entries}state\nschema=1\ninactive=true\n");
    let write = |dir: &Temp, value: &str| {
        let file = dir.0.join("recoverytoken.conf");
        fs::write(&file, value).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let prior = record(entry("a", "verified"));
    write(&old, &prior);
    let (code, receipt) = cli(&["recover", "receipt", "recoverytoken", old.path()], b"");
    assert_eq!(code, 0);
    let pin = receipt.trim();
    let review = |pin: &str| {
        cli(
            &[
                "--json",
                "recover",
                "journal-review",
                old.path(),
                current.path(),
                pin,
            ],
            b"",
        )
    };
    write(
        &current,
        &record(entry("a", "verified") + &entry("d", "rejected")),
    );
    let (code, out) = review(pin);
    assert_eq!(code, 0);
    assert!(out.contains("compatible_history") && out.contains(r#""authorized":false"#));
    assert_eq!(review(&"0".repeat(64)).0, 2);
    write(&current, &record(entry("a", "rejected")));
    assert!(review(pin).1.contains("history_mismatch"));
    write(&current, &record(entry("d", "verified")));
    assert_eq!(review(pin).0, 2);
    write(
        &current,
        &record(entry("a", "verified") + &entry("d", "consumed_pending")),
    );
    assert!(review(pin).1.contains("journal_review_refused"));
    assert_eq!(
        cli(
            &["recover", "journal-review", old.path(), old.path(), pin],
            b""
        )
        .0,
        2
    );
    assert_eq!(
        fs::read_to_string(old.0.join("recoverytoken.conf")).unwrap(),
        prior
    );
}

const SEAL_NS: &str = "goreecloud-passwordless-recoveryseal-v1";
#[test]
fn recoveryseal_exact_receipt_and_tamper_detection() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let t = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let context = "a".repeat(64);
    let issue = [
        "recover",
        "token-issue",
        t.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0, "{m}");
    let prepare = ["recover", "seal-prepare", t.path(), &context];
    assert_eq!(cli(&prepare, b"").0, 2);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                t.path(),
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m)
            ],
            &payload
        )
        .0,
        0
    );
    let (c, m) = cli(&prepare, b"");
    assert_eq!(c, 0, "{m}");
    let (c, receipt) = cli(&["recover", "receipt", "recoverytoken", t.path()], b"");
    assert_eq!(c, 0);
    assert_eq!(
        m,
        format!("{SEAL_NS}\ncontext={context}\nreceipt={}", receipt)
    );
    let file = t.0.join("recoverytoken.conf");
    let original = fs::read_to_string(&file).unwrap();
    let verify = ["--json", "recover", "seal-verify", t.path(), &context, &pin];
    let signed = fresh_payload(&signer, &m, SEAL_NS);
    let (c, o) = cli(&verify, &signed);
    assert_eq!(c, 0, "{o}");
    assert!(
        o.contains("\"exact_receipt_matched\":true")
            && o.contains("\"outcome_provenance_verified\":false")
    );
    assert_eq!(cli(&verify, &signed).0, 0); // detached archival evidence, not a freshness protocol
                                            // Preserve the signed message and actual signature bytes but introduce
                                            // noncanonical mixed line endings in the armor body.
    let mut noncanonical = signed.clone();
    let begin = b"-----BEGIN SSH SIGNATURE-----\n";
    let start = noncanonical
        .windows(begin.len())
        .position(|w| w == begin)
        .unwrap()
        + begin.len();
    let body_end = start
        + noncanonical[start..]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap();
    noncanonical.insert(body_end, b'\r');
    assert_eq!(cli(&verify, &noncanonical).0, 2);
    assert_eq!(cli(&verify, &signed).0, 0);

    let mut wrong = verify;
    wrong[4] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    assert_eq!(cli(&wrong, &signed).0, 2);
    let other = k.key("other-seal");
    assert_eq!(cli(&verify, &fresh_payload(&other, &m, SEAL_NS)).0, 2);
    assert_eq!(cli(&verify, &fresh_payload(&signer, &m, APPROVE_NS)).0, 2);
    assert_eq!(fs::read_to_string(&file).unwrap(), original);
    fs::write(&file, original.replace(" verified\n", " rejected\n")).unwrap();
    assert_eq!(cli(&["recover", "token-status", t.path()], b"").0, 0);
    assert_eq!(cli(&verify, &signed).0, 2);
    fs::write(&file, &original).unwrap();
    let (copy_code, _) = cli(&verify, &signed);
    assert_eq!(copy_code, 0); // restoring identical bytes is not detected
    let (c, m2) = cli(&issue, &key);
    assert_eq!(c, 0);
    assert_eq!(cli(&verify, &signed).0, 2);
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                t.path(),
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m2)
            ],
            b"invalid"
        )
        .0,
        2
    );
    assert_eq!(cli(&verify, &signed).0, 2);
}
#[test]
fn recoveryseal_refuses_legacy_empty_pending_and_obstructed() {
    let t = Temp::new();
    let context = "c".repeat(64);
    let args = ["recover", "seal-prepare", t.path(), &context];
    let file = t.0.join("recoverytoken.conf");
    assert_eq!(cli(&args, b"").0, 2);
    fs::write(&file, b"schema=1\ninactive=true\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&args, b"").0, 2);
    fs::write(
        &file,
        b"recovery-journal=1\nstate\nschema=1\ninactive=true\n",
    )
    .unwrap();
    assert_eq!(cli(&args, b"").0, 2);
    let row = format!(
        "entry={} {} {} ",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64)
    );
    let state = "state\nschema=1\ninactive=true\n";
    fs::write(
        &file,
        format!("recovery-journal=1\n{row}consumed_pending\n{state}"),
    )
    .unwrap();
    assert_eq!(cli(&args, b"").0, 2);
    let complete = format!("recovery-journal=1\n{row}rejected\n{state}");
    fs::write(&file, &complete).unwrap();
    assert_eq!(cli(&args, b"").0, 0);
    let lock = t.0.join(".recoverytoken-lock");
    fs::write(&lock, b"interrupted").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&args, b"").0, 2);
    assert!(lock.exists());
    assert_eq!(fs::read_to_string(&file).unwrap(), complete);
}

const ANCHOR_NS: &str = "goreecloud-passwordless-recoveryanchor-v1";
#[test]
fn recoveryanchor_signed_forward_link_and_divergence() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let current = Temp::new();
    let prior = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let context = "a".repeat(64);
    let issue = [
        "recover",
        "token-issue",
        current.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0, "{m}");
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                current.path(),
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m)
            ],
            b"invalid"
        )
        .0,
        2
    );
    let file = current.0.join("recoverytoken.conf");
    let archived = prior.0.join("recoverytoken.conf");
    fs::copy(&file, &archived).unwrap();
    let (c, r) = cli(&["recover", "receipt", "recoverytoken", prior.path()], b"");
    assert_eq!(c, 0);
    let r = r.trim();
    let prep = [
        "recover",
        "anchor-prepare",
        prior.path(),
        current.path(),
        r,
        &context,
    ];
    assert_eq!(cli(&prep, b"").0, 2);
    let (c, m) = cli(&issue, &key);
    assert_eq!(c, 0);
    assert_eq!(cli(&prep, b"").0, 2);
    let mut payload = key.clone();
    payload.extend(fresh_payload(&signer, &m, TOKEN_NS));
    assert_eq!(
        cli(
            &[
                "recover",
                "token-verify",
                current.path(),
                l.path(),
                a.path(),
                old.path(),
                new.path(),
                &h,
                &od,
                &nd,
                token_nonce(&m)
            ],
            &payload
        )
        .0,
        0
    );
    let (c, m) = cli(&prep, b"");
    assert_eq!(c, 0, "{m}");
    let (c, next) = cli(
        &["recover", "receipt", "recoverytoken", current.path()],
        b"",
    );
    assert_eq!(c, 0);
    assert_eq!(
        m,
        format!("{ANCHOR_NS}\ncontext={context}\nprior={r}\nnext={next}")
    );
    let verify = [
        "--json",
        "recover",
        "anchor-verify",
        prior.path(),
        current.path(),
        r,
        &context,
        &pin,
    ];
    let signed = fresh_payload(&signer, &m, ANCHOR_NS);
    let (c, o) = cli(&verify, &signed);
    assert_eq!(c, 0, "{o}");
    assert!(o.contains(next.trim()) && o.contains("\"repair_authorized\":false"));
    assert_eq!(cli(&verify, &fresh_payload(&signer, &m, SEAL_NS)).0, 2);
    assert_eq!(
        cli(
            &verify,
            &fresh_payload(&k.key("wrong-anchor"), &m, ANCHOR_NS)
        )
        .0,
        2
    );
    let mut wrong = verify;
    wrong[6] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    assert_eq!(cli(&wrong, &signed).0, 2);
    let original = fs::read_to_string(&file).unwrap();
    let prior_bytes = fs::read_to_string(&archived).unwrap();
    fs::write(&file, original.replace(" verified\n", " expired\n")).unwrap();
    assert_eq!(cli(&verify, &signed).0, 2);
    fs::write(&file, original.replacen(" rejected\n", " expired\n", 1)).unwrap();
    assert_eq!(cli(&prep, b"").0, 2);
    fs::write(&file, &prior_bytes).unwrap();
    assert_eq!(cli(&verify, &signed).0, 2);
    fs::write(&file, &original).unwrap();
    assert_eq!(cli(&verify, &signed).0, 0);
    assert_eq!(fs::read_to_string(&archived).unwrap(), prior_bytes);
}
#[test]
fn recoveryanchor_refuses_unsafe_and_wrong_prior() {
    let a = Temp::new();
    let b = Temp::new();
    let row = format!(
        "entry={} {} {} rejected\n",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64)
    );
    let row2 = format!(
        "entry={} {} {} expired\n",
        "d".repeat(64),
        "b".repeat(64),
        "c".repeat(64)
    );
    let old = format!("recovery-journal=1\n{row}state\nschema=1\ninactive=true\n");
    let new = format!("recovery-journal=1\n{row}{row2}state\nschema=1\ninactive=true\n");
    for (t, bytes) in [(&a, &old), (&b, &new)] {
        let f = t.0.join("recoverytoken.conf");
        fs::write(&f, bytes).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (c, r) = cli(&["recover", "receipt", "recoverytoken", a.path()], b"");
    assert_eq!(c, 0);
    let r = r.trim();
    let context = "e".repeat(64);
    let args = ["recover", "anchor-prepare", a.path(), b.path(), r, &context];
    assert_eq!(cli(&args, b"").0, 0);
    let mut wrong = args;
    wrong[4] = &context;
    assert_eq!(cli(&wrong, b"").0, 2);
    let mut same = args;
    same[3] = a.path();
    assert_eq!(cli(&same, b"").0, 2);
    let marker = b.0.join(".recoverytoken-lock");
    fs::write(&marker, b"interrupted").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&args, b"").0, 2);
    assert!(marker.exists());
    assert_eq!(
        fs::read_to_string(b.0.join("recoverytoken.conf")).unwrap(),
        new
    );
}

#[test]
fn anchorvault_signed_init_advance_and_conflicts() {
    let (old, _k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let current = Temp::new();
    let prior = Temp::new();
    let vault = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let context = "a".repeat(64);
    let issue = [
        "recover",
        "token-issue",
        current.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let finish = || {
        let (c, m) = cli(&issue, &key);
        assert_eq!(c, 0, "{m}");
        assert_eq!(
            cli(
                &[
                    "recover",
                    "token-verify",
                    current.path(),
                    l.path(),
                    a.path(),
                    old.path(),
                    new.path(),
                    &h,
                    &od,
                    &nd,
                    token_nonce(&m)
                ],
                b"invalid"
            )
            .0,
            2
        );
    };
    finish();
    fs::copy(
        current.0.join("recoverytoken.conf"),
        prior.0.join("recoverytoken.conf"),
    )
    .unwrap();
    let (c, r) = cli(&["recover", "receipt", "recoverytoken", prior.path()], b"");
    assert_eq!(c, 0);
    let r = r.trim();
    let (c, m) = cli(&["recover", "seal-prepare", prior.path(), &context], b"");
    assert_eq!(c, 0);
    let seal = fresh_payload(&signer, &m, SEAL_NS);
    let init = [
        "recover",
        "anchor-init",
        vault.path(),
        prior.path(),
        &context,
        &pin,
        r,
    ];
    let mut wrong = init;
    wrong[6] = &context;
    assert_eq!(cli(&wrong, &seal).0, 2);
    assert_eq!(cli(&init, &seal).0, 0);
    assert_eq!(cli(&init, &seal).0, 2);
    assert_eq!(
        cli(
            &["recover", "anchor-check", vault.path(), prior.path(), r],
            b""
        )
        .0,
        0
    );
    let (c, o) = cli(&["--json", "recover", "anchor-status", vault.path()], b"");
    assert_eq!(c, 0);
    assert!(o.contains("\"revision\":0"));
    finish();
    let (c, m) = cli(
        &[
            "recover",
            "anchor-prepare",
            prior.path(),
            current.path(),
            r,
            &context,
        ],
        b"",
    );
    assert_eq!(c, 0, "{m}");
    let payload = fresh_payload(&signer, &m, ANCHOR_NS);
    let advance = [
        "recover",
        "anchor-advance",
        vault.path(),
        prior.path(),
        current.path(),
        r,
    ];
    assert_eq!(cli(&advance, &seal).0, 2);
    let run = || cli(&advance, &payload);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(run);
        let y = s.spawn(run);
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    let (c, next) = cli(
        &["recover", "receipt", "recoverytoken", current.path()],
        b"",
    );
    assert_eq!(c, 0);
    assert_eq!(
        cli(
            &[
                "recover",
                "anchor-check",
                vault.path(),
                current.path(),
                next.trim()
            ],
            b""
        )
        .0,
        0
    );
    assert_eq!(
        cli(
            &["recover", "anchor-check", vault.path(), prior.path(), r],
            b""
        )
        .0,
        2
    );
    assert_eq!(cli(&advance, &payload).0, 2);
    let (c, o) = cli(&["--json", "recover", "anchor-status", vault.path()], b"");
    assert_eq!(c, 0);
    assert!(
        o.contains("\"revision\":1")
            && o.contains(next.trim())
            && o.contains("\"authorized\":false")
    );
    assert_eq!(
        cli(&["recover", "receipt", "anchorvault", vault.path()], b"").0,
        0
    );
    let marker = vault.0.join(".anchorvault-lock");
    fs::write(&marker, b"interrupted").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&["recover", "anchor-status", vault.path()], b"").0, 2);
    assert_eq!(
        cli(&["recover", "receipt", "anchorvault", vault.path()], b"").0,
        2
    );
    assert!(marker.exists());
}
#[test]
fn anchorvault_corruption_and_independent_receipt() {
    let v = Temp::new();
    let j = Temp::new();
    let p = v.0.join("anchorvault.conf");
    let r = "a".repeat(64);
    let text = format!(
        "schema=1\ncontext={}\npin={}\nreceipt={r}\nrevision=0\n",
        "b".repeat(64),
        "c".repeat(64)
    );
    fs::write(&p, &text).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cli(&["recover", "anchor-status", v.path()], b"").0, 0);
    assert_eq!(
        cli(
            &[
                "recover",
                "anchor-check",
                v.path(),
                j.path(),
                &"d".repeat(64)
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(
        cli(&["recover", "anchor-check", v.path(), v.path(), &r], b"").0,
        2
    );
    fs::write(&p, text.replace("revision=0", "revision=00")).unwrap();
    assert_eq!(cli(&["recover", "anchor-status", v.path()], b"").0, 2);
    assert!(v.0.join(".anchorvault-lock").exists());
}

#[test]
fn anchorcustody_checks_all_expected_metadata_and_successor() {
    let (old, k, a, l, new, user, signer, h, od, nd) = approve_fixture();
    let current = Temp::new();
    let prior = Temp::new();
    let vault = Temp::new();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let pin = fresh_pin(&signer);
    let context = "a".repeat(64);
    let issue = [
        "recover",
        "token-issue",
        current.path(),
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        &od,
        &nd,
        &pin,
        "120",
    ];
    let finish = || {
        let (c, m) = cli(&issue, &key);
        assert_eq!(c, 0, "{m}");
        assert_eq!(
            cli(
                &[
                    "recover",
                    "token-verify",
                    current.path(),
                    l.path(),
                    a.path(),
                    old.path(),
                    new.path(),
                    &h,
                    &od,
                    &nd,
                    token_nonce(&m)
                ],
                b"invalid"
            )
            .0,
            2
        );
    };
    finish();
    fs::copy(
        current.0.join("recoverytoken.conf"),
        prior.0.join("recoverytoken.conf"),
    )
    .unwrap();
    let (c, r) = cli(&["recover", "receipt", "recoverytoken", prior.path()], b"");
    assert_eq!(c, 0);
    let r = r.trim();
    let (c, m) = cli(&["recover", "seal-prepare", prior.path(), &context], b"");
    assert_eq!(c, 0);
    assert_eq!(
        cli(
            &[
                "recover",
                "anchor-init",
                vault.path(),
                prior.path(),
                &context,
                &pin,
                r
            ],
            &fresh_payload(&signer, &m, SEAL_NS)
        )
        .0,
        0
    );
    let check = [
        "recover",
        "custody-check",
        vault.path(),
        prior.path(),
        r,
        &context,
        &pin,
        "0",
    ];
    assert_eq!(cli(&check, b"").0, 0);
    finish();
    let (c, m) = cli(
        &[
            "recover",
            "anchor-prepare",
            prior.path(),
            current.path(),
            r,
            &context,
        ],
        b"",
    );
    assert_eq!(c, 0);
    let (c, next) = cli(
        &["recover", "receipt", "recoverytoken", current.path()],
        b"",
    );
    assert_eq!(c, 0);
    let next = next.trim();
    let good = fresh_payload(&signer, &m, ANCHOR_NS);
    let advance = [
        "recover",
        "custody-advance",
        vault.path(),
        prior.path(),
        current.path(),
        r,
        &context,
        &pin,
        "0",
        next,
    ];
    let f = vault.0.join("anchorvault.conf");
    let original = fs::read_to_string(&f).unwrap();
    let bad_pin = fresh_pin(&k.key("wrong-custodian"));
    let alt = "b".repeat(64);
    for (from, to) in [
        (format!("context={context}"), format!("context={alt}")),
        (format!("pin={pin}"), format!("pin={bad_pin}")),
        ("revision=0".into(), "revision=1".into()),
    ] {
        let bad = original.replace(&from, &to);
        fs::write(&f, &bad).unwrap();
        assert_eq!(cli(&check, b"").0, 2);
        assert_eq!(cli(&advance, &good).0, 2);
        assert_eq!(fs::read_to_string(&f).unwrap(), bad);
    }
    fs::write(&f, &original).unwrap();
    for (i, v) in [
        (5, alt.as_str()),
        (6, bad_pin.as_str()),
        (7, "00"),
        (7, "1"),
    ] {
        let mut args = check;
        args[i] = v;
        assert_eq!(cli(&args, b"").0, 2);
    }
    let mut wrong = advance;
    wrong[9] = &alt;
    assert_eq!(cli(&wrong, &good).0, 2);
    assert_eq!(fs::read_to_string(&f).unwrap(), original);
    let run = || cli(&advance, &good);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(run);
        let y = s.spawn(run);
        (x.join().unwrap(), y.join().unwrap())
    });
    assert!(matches!((x.0, y.0), (0, 2) | (2, 0)));
    assert_eq!(
        cli(
            &[
                "recover",
                "custody-check",
                vault.path(),
                current.path(),
                next,
                &context,
                &pin,
                "1"
            ],
            b""
        )
        .0,
        0
    );
    assert_eq!(cli(&check, b"").0, 2);
    assert_eq!(cli(&advance, &good).0, 2);
    // An externally retained latest tuple detects a restored older valid vault.
    fs::write(&f, &original).unwrap();
    assert_eq!(
        cli(
            &[
                "recover",
                "custody-check",
                vault.path(),
                current.path(),
                next,
                &context,
                &pin,
                "1"
            ],
            b""
        )
        .0,
        2
    );
    assert_eq!(cli(&check, b"").0, 0); // old expected tuple still accepts old data
}

#[test]
fn forward_plan_exact_target_and_obstruction_refusal() {
    let (old, k, a, l, new, user, _signer, h, od, nd) = approve_fixture();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let ledger = l.0.join("trust-ledger.conf");
    let auth = a.0.join("authority.conf");
    let original = fs::read_to_string(&auth).unwrap();
    let ledger_bytes = fs::read_to_string(&ledger).unwrap();
    let next = ledger_bytes
        .lines()
        .last()
        .unwrap()
        .split(' ')
        .last()
        .unwrap();
    let (_, version) = revision(&new);
    let args = [
        "--json",
        "recover",
        "forward-plan",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        next,
        &od,
        &nd,
    ];
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 0, "{o}");
    let sha = |b: &str| {
        let mut child = std::process::Command::new("/usr/bin/sha256sum")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), b.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    let target = original
        .lines()
        .map(|line| {
            if line.starts_with("digest=") {
                format!("digest={nd}")
            } else if line.starts_with("version=") {
                format!("version={version}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(o.contains(&format!(
        "\"current_authority_sha256\":\"{}\"",
        sha(&original)
    )));
    assert!(o.contains(&format!("\"target_authority_sha256\":\"{}\"", sha(&target))));
    assert!(o.contains(&format!("\"next_head\":\"{next}\"")));
    assert!(o.contains("\"repair_authorized\":false") && o.contains("\"store_mutation\":false"));
    let (_, statement) = cli(
        &[
            "recover",
            "prepare",
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            &h,
            &od,
            &nd,
            &"a".repeat(64),
            "120",
        ],
        &key,
    );
    let evidence = statement
        .lines()
        .nth(2)
        .unwrap()
        .strip_prefix("evidence=")
        .unwrap();
    assert!(o.contains(&format!("\"evidence\":\"{evidence}\"")));
    for (index, wrong) in [
        (7, &"f".repeat(64)),
        (8, &"e".repeat(64)),
        (9, &"d".repeat(64)),
        (10, &"c".repeat(64)),
    ] {
        let mut bad = args;
        bad[index] = wrong;
        assert_eq!(cli(&bad, &key).0, 2);
    }
    assert_eq!(
        cli(
            &args,
            &fs::read(k.key("wrong-plan-key").with_extension("pub")).unwrap()
        )
        .0,
        2
    );
    assert_eq!(fs::read_to_string(&auth).unwrap(), original);
    assert_eq!(fs::read_to_string(&ledger).unwrap(), ledger_bytes);
    let marker = a.0.join(".authority-lock");
    assert_eq!(fs::read(&marker).unwrap(), b"fixture interrupted");
    fs::write(&marker, b"changed interruption evidence").unwrap();
    let (c, changed) = cli(&args, &key);
    assert_eq!(c, 0);
    assert_ne!(changed, o);
    fs::remove_file(&marker).unwrap();
    assert_eq!(cli(&args, &key).0, 2);
    assert_eq!(fs::read_to_string(&auth).unwrap(), original);
}

#[test]
fn forward_check_matches_retained_plan_and_distinguishes_obstruction() {
    let (old, k, a, l, new, user, _signer, h, od, nd) = approve_fixture();
    let key = fs::read(user.with_extension("pub")).unwrap();
    let ledger = l.0.join("trust-ledger.conf");
    let auth = a.0.join("authority.conf");
    let am = a.0.join(".authority-lock");
    let lm = l.0.join(".ledger-lock");
    let original = fs::read_to_string(&auth).unwrap();
    let ledger_bytes = fs::read_to_string(&ledger).unwrap();
    let next = ledger_bytes
        .lines()
        .last()
        .unwrap()
        .split(' ')
        .last()
        .unwrap();
    let (_, version) = revision(&new);
    let (code, plan) = cli(
        &[
            "recover",
            "forward-plan",
            l.path(),
            a.path(),
            old.path(),
            new.path(),
            &h,
            next,
            &od,
            &nd,
        ],
        &key,
    );
    assert_eq!(code, 0, "{plan}");
    let field = |name: &str| {
        plan.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap()
    };
    let args = [
        "--json",
        "recover",
        "forward-check",
        l.path(),
        a.path(),
        old.path(),
        new.path(),
        &h,
        next,
        &od,
        &nd,
        field("target_authority_sha256"),
        field("ledger_receipt"),
        field("old_receipt"),
        field("new_receipt"),
    ];
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 2);
    assert!(!o.contains("forward_postconditions_matched"));
    // Model the exact proposed outcome in disposable fixtures, never a live repair.
    let target = original
        .lines()
        .map(|line| {
            if line.starts_with("digest=") {
                format!("digest={nd}")
            } else if line.starts_with("version=") {
                format!("version={version}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&auth, &target).unwrap();
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 2);
    assert!(o.contains("forward_postconditions_matched") && o.contains("\"unobstructed\":false"));
    assert!(o.contains("\"authority_marker\":true") && o.contains("\"ledger_marker\":true"));
    assert_eq!(fs::read(&am).unwrap(), b"fixture interrupted");
    assert_eq!(fs::read(&lm).unwrap(), b"fixture interrupted");
    fs::remove_file(&am).unwrap();
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 2);
    assert!(
        o.contains("forward_postconditions_matched")
            && o.contains("\"authority_marker\":false")
            && o.contains("\"ledger_marker\":true")
    );
    fs::remove_file(&lm).unwrap();
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 0, "{o}");
    for expected in [
        "\"unobstructed\":true",
        "\"published_receipts_matched\":true",
        "\"target_authority_matched\":true",
        "\"execution_provenance_verified\":false",
        "\"authorized\":false",
    ] {
        assert!(o.contains(expected));
    }
    let wrong = "f".repeat(64);
    for index in 7..15 {
        let mut bad = args;
        bad[index] = &wrong;
        let (c, o) = cli(&bad, &key);
        assert_eq!(c, 2, "{index}");
        assert!(!o.contains("forward_postconditions_matched"));
    }
    let wrong_key = fs::read(k.key("postcondition-wrong-key").with_extension("pub")).unwrap();
    assert_eq!(cli(&args, &wrong_key).0, 2);
    fs::write(&am, b"fixture interrupted").unwrap();
    fs::set_permissions(&am, fs::Permissions::from_mode(0o600)).unwrap();
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 2);
    assert!(!o.contains("forward_postconditions_matched"));
    fs::remove_file(&am).unwrap();
    let stage = l.0.join(format!(".ledger-stage-{}", "a".repeat(64)));
    fs::write(&stage, b"staging").unwrap();
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).unwrap();
    let (code, o) = cli(&args, &key);
    assert_eq!(code, 2);
    assert!(!o.contains("forward_postconditions_matched"));
    assert!(stage.exists());
    fs::remove_file(stage).unwrap();
    fs::write(&auth, &original).unwrap();
    assert_eq!(cli(&args, &key).0, 2);
    fs::write(&auth, &target).unwrap();
    assert_eq!(cli(&args, &key).0, 0);
    assert_eq!(fs::read_to_string(&auth).unwrap(), target);
    assert_eq!(fs::read_to_string(&ledger).unwrap(), ledger_bytes);
    assert!(!am.exists() && !lm.exists());
}

#[test]
fn mixed_key_types_revoke_independently() {
    let (old, k, ca, user) = empty_setup();
    let typed = |name: &str, bits: &str| {
        let p = k.0.join(name);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", bits, "-N", "", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    };
    let ed = k.key("ed");
    let p256 = typed("p256", "256");
    let p384 = typed("p384", "384");
    let sign_with = |key: &Path| {
        let c = cert(&ca, key, Some(P), "-1m:+5m", &[]);
        sign(&c, P, NONCE, gc_passwordless::trust::NAMESPACE)
    };
    let (sig_ed, sig_p256, sig_p384) = (sign_with(&ed), sign_with(&p256), sign_with(&p384));
    assert_eq!(check(&old, P, NONCE, &sig_ed).0, 0);
    assert_eq!(check(&old, P, NONCE, &sig_p256).0, 0);
    let (c, o) = check(&old, P, NONCE, &sig_p384);
    assert!(c == 2 && o.contains("certificate_profile_rejected"), "{o}");
    let (middle, last) = (Temp::new(), Temp::new());
    let d0 = revision(&old).0;
    assert_eq!(successor(&old, &middle, &d0, &p384).0, 2);
    assert_eq!(successor(&old, &middle, &d0, &p256).0, 0);
    assert_eq!(check(&middle, P, NONCE, &sig_ed).0, 0);
    assert_eq!(check(&middle, P, NONCE, &sig_p256).0, 2);
    let d1 = revision(&middle).0;
    assert_eq!(successor(&middle, &last, &d1, &ed).0, 0);
    assert_eq!(check(&last, P, NONCE, &sig_ed).0, 2);
    assert_eq!(check(&last, P, NONCE, &sig_p256).0, 2);
    let d2 = revision(&last).0;
    let (c, o) = prove_delta(&old, &middle, &d0, &d1, &p256);
    assert!(
        c == 0 && o.contains("\"status\":\"explicit_p256_addition_verified\""),
        "{o}"
    );
    let (c, o) = prove_delta(&middle, &last, &d1, &d2, &ed);
    assert!(
        c == 0 && o.contains("\"status\":\"explicit_ed25519_addition_verified\""),
        "{o}"
    );
    assert_eq!(prove_delta(&old, &middle, &d0, &d1, &ed).0, 2);
    assert_eq!(prove_delta(&middle, &last, &d1, &d2, &user).0, 2);
}
