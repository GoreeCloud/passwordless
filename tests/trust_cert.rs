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
    let user = k.key("user");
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
