#[cfg(target_os = "linux")]
mod integration {
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let d = std::env::temp_dir().join(format!(
                "gc-pw-credential-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
            Self(d)
        }
        fn key(&self, name: &str) -> PathBuf {
            let p = self.0.join(name);
            let status = Command::new("/usr/bin/ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "fixture-private-comment",
                    "-f",
                ])
                .arg(&p)
                .status()
                .unwrap();
            assert!(status.success());
            p
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in ["ca", "ca.pub", "user", "user.pub", "user-cert.pub"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
    fn cli(args: &[&str], input: &[u8]) -> (i32, String, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }
    fn public(p: &Path) -> Vec<u8> {
        fs::read(p.with_extension("pub")).unwrap()
    }
    #[test]
    fn real_public_key_and_signed_certificate() {
        let d = Fixture::new();
        let ca = d.key("ca");
        let user = d.key("user");
        assert_eq!(
            fs::metadata(&d.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let pubkey = public(&user);
        let (code, out, err) = cli(&["--json", "device", "inspect"], &pubkey);
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("parsed_public_credential")
                && out.contains("ssh-ed25519")
                && out.contains("\"trusted\":false")
                && !out.contains("fixture-private-comment")
        );
        let status = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-s"])
            .arg(&ca)
            .args([
                "-I",
                "fixture-secret-id",
                "-n",
                "fixture-secret-principal",
                "-V",
                "-1m:+5m",
                "-O",
                "clear",
            ])
            .arg(user.with_extension("pub"))
            .status()
            .unwrap();
        assert!(status.success());
        let cert = fs::read(d.0.join("user-cert.pub")).unwrap();
        let (code, out, err) = cli(&["--json", "cert", "inspect"], &cert);
        assert_eq!(code, 0, "{err} {out}");
        assert!(
            out.contains("ssh-ed25519-cert-v01@openssh.com")
                && out.contains("\"authorized\":false")
                && !out.contains("fixture-secret")
                && !out.contains("SHA256:")
        );
        assert_eq!(cli(&["--json", "device", "inspect"], &cert).0, 2);
        assert_eq!(cli(&["--json", "cert", "inspect"], &pubkey).0, 2);
        let (code, out, err) = cli(&["--json", "device", "inspect"], &fs::read(&user).unwrap());
        assert_eq!(code, 2);
        assert!(!out.contains("PRIVATE KEY") && !err.contains("PRIVATE KEY"));
        let bogus = b"ssh-ed25519 AAAA fixture-secret";
        let (code, out, err) = cli(&["--json", "device", "inspect"], bogus);
        assert_eq!(code, 2);
        assert!(!out.contains("fixture-secret") && !err.contains("fixture-secret"));
    }
    #[test]
    fn expired_host_certificate_is_only_parsed() {
        let d = Fixture::new();
        let ca = d.key("ca");
        let user = d.key("user");
        let status = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-s"])
            .arg(&ca)
            .args([
                "-h",
                "-I",
                "expired-fixture",
                "-n",
                "fixture.invalid",
                "-V",
                "-10m:-5m",
            ])
            .arg(user.with_extension("pub"))
            .status()
            .unwrap();
        assert!(status.success());
        let cert = fs::read(d.0.join("user-cert.pub")).unwrap();
        let (code, out, err) = cli(&["--json", "cert", "inspect"], &cert);
        assert_eq!(code, 0, "{err} {out}");
        assert!(
            out.contains("parsed_public_credential")
                && out.contains("\"trusted\":false")
                && out.contains("\"authorized\":false")
        );
        assert!(!out.contains("expired-fixture"));
    }
    #[test]
    fn invalid_cert_is_rejected() {
        let (code, out, _) = cli(
            &["--json", "cert", "inspect"],
            b"ssh-ed25519-cert-v01@openssh.com AAAA",
        );
        assert_eq!(code, 2);
        assert!(out.contains("openssh_rejected_or_timed_out"));
    }
    #[test]
    fn policy_default_roundtrip() {
        let (code, out, _) = cli(&["policy", "default"], b"");
        assert_eq!(code, 0);
        let (code, out, _) = cli(&["--json", "policy", "check"], out.as_bytes());
        assert_eq!(code, 0);
        assert!(out.contains("valid_advisory_policy") && out.contains("\"enforced\":false"));
    }
    #[test]
    fn unsafe_policy_rejected() {
        let (_, p, _) = cli(&["policy", "default"], b"");
        let (code, out, _) = cli(
            &["--json", "policy", "check"],
            p.replace(
                "allow_agent_forwarding=false",
                "allow_agent_forwarding=true",
            )
            .as_bytes(),
        );
        assert_eq!(code, 2);
        assert!(out.contains("outside_safety_bounds") && out.contains("\"authorized\":false"));
    }
    #[test]
    fn unknown_policy_redacted() {
        let (_, p, _) = cli(&["policy", "default"], b"");
        let (code, out, err) = cli(
            &["--json", "policy", "check"],
            format!("{p}secret=private-secret").as_bytes(),
        );
        assert_eq!(code, 2);
        assert!(!out.contains("private-secret") && !err.contains("private-secret"));
    }
}
