//! Verify a caller-supplied challenge/signature/key tuple; not enrollment or authentication.
use crate::{
    credential::{self, Kind},
    local::random_hex,
};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    process::{Command, Stdio},
};
pub const NAMESPACE: &str = "goreecloud-passwordless-proof-v1";
const PRINCIPAL: &str = "gc-passwordless-proof";
const LIMIT: usize = 24_576;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Input,
    Unavailable,
    Rejected,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Input => "invalid_proof_input",
            Self::Unavailable => "proof_verifier_unavailable",
            Self::Rejected => "signature_rejected",
        }
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let p = PathBuf::from("/tmp").join(format!("gc-pw-proof-{}", random_hex()?));
        fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(Self(p))
    }
    fn write(&self, name: &str, data: &str) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join(name))?;
        f.write_all(data.as_bytes())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for name in ["allowed", "signature"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
fn parse(input: &str) -> Result<(&str, String, &str), Error> {
    if input.len() > LIMIT {
        return Err(Error::Input);
    }
    let mut lines = input.splitn(3, '\n');
    let challenge = lines.next().ok_or(Error::Input)?;
    let key = lines.next().ok_or(Error::Input)?;
    let sig = lines.next().ok_or(Error::Input)?;
    if challenge.len() != 64
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Input);
    }
    let (algorithm, _, key) = credential::normalize(key, Kind::Key).map_err(|_| Error::Input)?;
    // Initial possession verification deliberately supports software Ed25519 only.
    if algorithm != "ssh-ed25519" {
        return Err(Error::Input);
    }
    validate_signature(sig)?;
    Ok((challenge, key, sig))
}
pub(crate) fn validate_signature(sig: &str) -> Result<(), Error> {
    if sig.len() > 16_384 {
        return Err(Error::Input);
    }
    let body = sig
        .strip_prefix("-----BEGIN SSH SIGNATURE-----\n")
        .and_then(|s| s.strip_suffix("-----END SSH SIGNATURE-----\n"))
        .ok_or(Error::Input)?;
    if body.is_empty()
        || !body.ends_with('\n')
        || !body.lines().all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
    {
        return Err(Error::Input);
    }
    Ok(())
}
pub fn verify(input: &str) -> Result<(), Error> {
    let (challenge, key, sig) = parse(input)?;
    verify_message(&key, challenge, sig, NAMESPACE)
}
pub(crate) fn verify_message(
    key: &str,
    message: &str,
    sig: &str,
    namespace: &'static str,
) -> Result<(), Error> {
    validate_signature(sig)?;
    let scratch = Scratch::new().map_err(|_| Error::Unavailable)?;
    scratch
        .write(
            "allowed",
            &format!("{PRINCIPAL} namespaces=\"{namespace}\" {key}"),
        )
        .map_err(|_| Error::Unavailable)?;
    scratch
        .write("signature", sig)
        .map_err(|_| Error::Unavailable)?;
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=1s",
            "3s",
            "/usr/bin/ssh-keygen",
            "-Y",
            "verify",
            "-f",
        ])
        .arg(scratch.0.join("allowed"))
        .args(["-I", PRINCIPAL, "-n", namespace, "-s"])
        .arg(scratch.0.join("signature"))
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let wrote = child
        .stdin
        .take()
        .ok_or(Error::Unavailable)?
        .write_all(message.as_bytes());
    let status = child.wait().map_err(|_| Error::Unavailable)?;
    if wrote.is_err() || !status.success() {
        return Err(Error::Rejected);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_challenge() {
        assert_eq!(parse("wrong\nssh-ed25519 AAAA\n"), Err(Error::Input));
    }
    #[test]
    fn private_key_rejected() {
        assert!(parse(&format!(
            "{}\n-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "a".repeat(64)
        ))
        .is_err());
    }
    #[test]
    fn invalid_signature_framing() {
        assert!(parse(&format!(
            "{}\nssh-ed25519 AAAA\nnot signature",
            "a".repeat(64)
        ))
        .is_err());
    }
}
