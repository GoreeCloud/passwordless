//! Ephemeral development-only certificate issuer; no existing CA private key is accepted.
use crate::{
    credential::{self, Kind},
    local, trust,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Policy,
    Issuer,
    Profile,
    Cleanup,
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_fixture_input",
            Self::Policy => "fixture_policy_rejected",
            Self::Issuer => "fixture_issuer_failed",
            Self::Profile => "fixture_certificate_rejected",
            Self::Cleanup => "fixture_cleanup_indeterminate",
        }
    }
}
pub struct Issued {
    pub ca: String,
    pub certificate: String,
    pub ttl: u32,
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, Error> {
        let p = PathBuf::from("/tmp").join(format!(
            "gc-pw-sign-{}",
            local::random_hex().map_err(|_| Error::Issuer)?
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|_| Error::Issuer)?;
        if fs::metadata(&p).map_err(|_| Error::Issuer)?.mode() & 0o7777 != 0o700 {
            return Err(Error::Issuer);
        }
        Ok(Self(p))
    }
    fn read(&self, n: &str) -> Result<String, Error> {
        let mut v = String::new();
        File::open(self.0.join(n))
            .map_err(|_| Error::Issuer)?
            .take(8193)
            .read_to_string(&mut v)
            .map_err(|_| Error::Issuer)?;
        if v.len() > 8192 {
            return Err(Error::Issuer);
        }
        Ok(v)
    }
    fn write(&self, n: &str, data: &str) -> Result<(), Error> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(n))
            .and_then(|mut f| f.write_all(data.as_bytes()))
            .map_err(|_| Error::Issuer)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for n in ["ca", "ca.pub", "subject.pub", "subject-cert.pub"] {
            let _ = fs::remove_file(self.0.join(n));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
pub fn issue(policy_dir: &Path, principal: &str, ttl: u32, subject: &str) -> Result<Issued, Error> {
    if !trust::principal(principal) || !principal.as_bytes()[0].is_ascii_alphanumeric() {
        return Err(Error::Input);
    }
    let policy = local::load(policy_dir).map_err(|_| Error::Policy)?;
    if ttl < 60 || ttl > policy.certificate_ttl_seconds || policy.offline_ttl_seconds != 0 {
        return Err(Error::Policy);
    }
    let subject = trust::subject_key(subject).map_err(|_| Error::Input)?;
    let d = Scratch::new()?;
    d.write("subject.pub", &subject)?;
    let mut cmd = trust::command("/usr/bin/ssh-keygen");
    cmd.args([
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "gc-pw-ephemeral-fixture",
        "-f",
    ])
    .arg(d.0.join("ca"));
    trust::run(cmd, b"").map_err(|_| Error::Issuer)?;
    let ca_path = d.0.join("ca");
    if fs::symlink_metadata(&ca_path)
        .map_err(|_| Error::Issuer)?
        .mode()
        & 0o7777
        != 0o600
    {
        return Err(Error::Issuer);
    }
    let ca = trust::ca_key(&d.read("ca.pub")?).map_err(|_| Error::Issuer)?;
    let mut cmd = trust::command("/usr/bin/ssh-keygen");
    cmd.args(["-q", "-s"])
        .arg(&ca_path)
        .args([
            "-I",
            "fixture",
            "-n",
            principal,
            "-V",
            &format!("+0s:+{ttl}s"),
            "-O",
            "clear",
        ])
        .arg(d.0.join("subject.pub"));
    let signed = trust::run(cmd, b"");
    // Do not return any certificate unless private CA file removal succeeds.
    fs::remove_file(&ca_path).map_err(|_| Error::Cleanup)?;
    signed.map_err(|_| Error::Issuer)?;
    let (alg, _, certificate) =
        credential::normalize(&d.read("subject-cert.pub")?, Kind::Certificate)
            .map_err(|_| Error::Profile)?;
    // OpenSSH must certify the key type that was supplied.
    let expected = if subject.starts_with(credential::P256) {
        credential::P256_CERT
    } else {
        credential::ED25519_CERT
    };
    if alg != expected {
        return Err(Error::Profile);
    }
    let mut cmd = trust::command("/usr/bin/ssh-keygen");
    cmd.args(["-L", "-f", "/dev/stdin"]);
    let report = trust::run(cmd, certificate.as_bytes()).map_err(|_| Error::Profile)?;
    let (start, end) = trust::cert_profile(&report, principal).map_err(|_| Error::Profile)?;
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Profile)?
            .as_secs(),
    )
    .map_err(|_| Error::Profile)?;
    if end.checked_sub(start) != Some(i64::from(ttl)) || now < start || now >= end {
        return Err(Error::Profile);
    }
    if local::load(policy_dir).map_err(|_| Error::Policy)? != policy {
        return Err(Error::Policy);
    }
    Ok(Issued {
        ca: ca.trim_end().into(),
        certificate: certificate.trim_end().into(),
        ttl,
    })
}
