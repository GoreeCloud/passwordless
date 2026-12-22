//! Public credential parsing via installed OpenSSH; never establishes trust.
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};
pub const PUBLIC_LIMIT: usize = 8192;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Key,
    Certificate,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Inspection {
    pub algorithm: &'static str,
    pub kind: Kind,
    pub security_key_format: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectError {
    InvalidInput,
    Unavailable,
    Rejected,
    UnexpectedOutput,
}
impl InspectError {
    pub fn label(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_public_credential_input",
            Self::Unavailable => "inspection_unavailable",
            Self::Rejected => "openssh_rejected_or_timed_out",
            Self::UnexpectedOutput => "unexpected_inspector_output",
        }
    }
}
const TYPES: &[(&str, &str)] = &[
    ("ssh-ed25519", "ED25519"),
    ("ssh-rsa", "RSA"),
    ("ecdsa-sha2-nistp256", "ECDSA"),
    ("ecdsa-sha2-nistp384", "ECDSA"),
    ("ecdsa-sha2-nistp521", "ECDSA"),
    ("sk-ssh-ed25519@openssh.com", "ED25519-SK"),
    ("sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA-SK"),
    ("ssh-ed25519-cert-v01@openssh.com", "ED25519-CERT"),
    ("ssh-rsa-cert-v01@openssh.com", "RSA-CERT"),
    ("ecdsa-sha2-nistp256-cert-v01@openssh.com", "ECDSA-CERT"),
    ("ecdsa-sha2-nistp384-cert-v01@openssh.com", "ECDSA-CERT"),
    ("ecdsa-sha2-nistp521-cert-v01@openssh.com", "ECDSA-CERT"),
    ("sk-ssh-ed25519-cert-v01@openssh.com", "ED25519-SK-CERT"),
    (
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ECDSA-SK-CERT",
    ),
];
pub(crate) fn normalize(
    input: &str,
    kind: Kind,
) -> Result<(&'static str, &'static str, String), InspectError> {
    if input.len() > PUBLIC_LIMIT {
        return Err(InspectError::InvalidInput);
    }
    let mut lines = input.lines();
    let line = lines.next().ok_or(InspectError::InvalidInput)?;
    if lines.next().is_some()
        || !line.is_ascii()
        || line.bytes().any(|b| b.is_ascii_control() && b != b'\t')
    {
        return Err(InspectError::InvalidInput);
    }
    let mut fields = line.split_ascii_whitespace();
    let name = fields.next().ok_or(InspectError::InvalidInput)?;
    let blob = fields.next().ok_or(InspectError::InvalidInput)?;
    let (name, label) = TYPES
        .iter()
        .copied()
        .find(|(t, _)| *t == name)
        .ok_or(InspectError::InvalidInput)?;
    if name.contains("-cert-v01@") != (kind == Kind::Certificate) {
        return Err(InspectError::InvalidInput);
    }
    // Restrict transport framing only; OpenSSH owns all actual key decoding.
    if blob.is_empty()
        || !blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(InspectError::InvalidInput);
    }
    Ok((name, label, format!("{name} {blob}\n")))
}
// Fixed trusted path, cleared environment, bounded time and output, no shell.
pub(crate) fn keygen(flag: &'static str, input: &str) -> Result<String, InspectError> {
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=1s",
            "3s",
            "/usr/bin/ssh-keygen",
            flag,
            "-f",
            "/dev/stdin",
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| InspectError::Unavailable)?;
    let write = child
        .stdin
        .take()
        .ok_or(InspectError::Unavailable)?
        .write_all(input.as_bytes());
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or(InspectError::Unavailable)?
        .take(65_537)
        .read_to_end(&mut bytes);
    let status = child.wait().map_err(|_| InspectError::Unavailable)?;
    if bytes.len() > 65_536 {
        return Err(InspectError::UnexpectedOutput);
    }
    if read.is_err() || write.is_err() || !status.success() {
        return Err(InspectError::Rejected);
    }
    String::from_utf8(bytes).map_err(|_| InspectError::UnexpectedOutput)
}
pub fn inspect(input: &str, kind: Kind) -> Result<Inspection, InspectError> {
    let (algorithm, label, normalized) = normalize(input, kind)?;
    let flag = if kind == Kind::Certificate {
        "-L"
    } else {
        "-l"
    };
    let text = keygen(flag, &normalized)?;
    let valid = match kind {
        Kind::Key => text.lines().count() == 1 && text.trim_end().ends_with(&format!("({label})")),
        Kind::Certificate => {
            let types: Vec<_> = text
                .lines()
                .filter_map(|l| l.trim_start().strip_prefix("Type: "))
                .collect();
            types.len() == 1
                && (types[0] == format!("{algorithm} user certificate")
                    || types[0] == format!("{algorithm} host certificate"))
        }
    };
    if !valid {
        return Err(InspectError::UnexpectedOutput);
    }
    Ok(Inspection {
        algorithm,
        kind,
        security_key_format: algorithm.starts_with("sk-"),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_pem_rejected() {
        assert_eq!(
            normalize("-----BEGIN OPENSSH PRIVATE KEY-----", Kind::Key),
            Err(InspectError::InvalidInput)
        );
    }
    #[test]
    fn comments_stripped() {
        let (_, _, s) = normalize("ssh-ed25519 AAAA secret-comment", Kind::Key).unwrap();
        assert_eq!(s, "ssh-ed25519 AAAA\n");
    }
    #[test]
    fn multiline_refused() {
        assert!(normalize("ssh-ed25519 AAAA\nssh-ed25519 BBBB", Kind::Key).is_err());
    }
    #[test]
    fn options_refused() {
        assert!(normalize("command=foo ssh-ed25519 AAAA", Kind::Key).is_err());
    }
    #[test]
    fn type_mismatch() {
        assert!(normalize("ssh-ed25519 AAAA", Kind::Certificate).is_err());
        assert!(normalize("ssh-ed25519-cert-v01@openssh.com AAAA", Kind::Key).is_err());
    }
    #[test]
    fn unsupported() {
        assert!(normalize("ssh-dss AAAA", Kind::Key).is_err());
    }
    #[test]
    fn blob_invalid() {
        assert!(normalize("ssh-ed25519 ../../x", Kind::Key).is_err());
    }
    #[test]
    fn size_limit() {
        assert!(normalize(
            &format!("ssh-ed25519 {}", "A".repeat(PUBLIC_LIMIT)),
            Kind::Key
        )
        .is_err());
    }
}
