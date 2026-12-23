//! Owner-selected immutable CA/KRL snapshot and restricted SSHSIG certificate profile.
use crate::{
    credential::{self, Kind},
    local::{self, Store},
    proof,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
pub const NAMESPACE: &str = "goreecloud-passwordless-cert-v1";
const KRL_LIMIT: usize = 65536;
const ANCHOR: &str = "anchor.conf";
const KRL: &str = "revocations.krl";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Input,
    Store,
    Unavailable,
    Rejected,
    Profile,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Input => "invalid_trust_input",
            Self::Store => "trust_snapshot_missing_or_indeterminate",
            Self::Unavailable => "openssh_verifier_unavailable",
            Self::Rejected => "certificate_signature_or_trust_rejected",
            Self::Profile => "certificate_profile_rejected",
        }
    }
}
fn store(_: io::Error) -> Error {
    Error::Store
}
pub(crate) fn principal(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
}
fn challenge(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn ca_key(input: &str) -> Result<String, Error> {
    let (alg, _, canon) = credential::normalize(input, Kind::Key).map_err(|_| Error::Input)?;
    if alg != "ssh-ed25519"
        || !canon.strip_prefix("ssh-ed25519 ").is_some_and(|v| {
            v.trim_end().len() == 68
                && v.trim_end()
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        })
    {
        return Err(Error::Input);
    }
    credential::inspect(&canon, Kind::Key).map_err(|_| Error::Input)?;
    Ok(canon)
}
/// A device or certificate subject key: Ed25519 or P-256, in its one accepted
/// spelling. Authorities, reviewers and checkpoint signers stay Ed25519.
pub(crate) fn subject_key(input: &str) -> Result<String, Error> {
    let (_, _, canon) = credential::normalize(input, Kind::Key).map_err(|_| Error::Input)?;
    if !credential::canonical_device_key(canon.trim_end()) {
        return Err(Error::Input);
    }
    credential::inspect(&canon, Kind::Key).map_err(|_| Error::Input)?;
    Ok(canon)
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, Error> {
        let p = PathBuf::from("/tmp").join(format!(
            "gc-pw-cert-{}",
            local::random_hex().map_err(store)?
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(store)?;
        Ok(Self(p))
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<PathBuf, Error> {
        let p = self.0.join(name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .map_err(store)?;
        f.write_all(data).map_err(store)?;
        Ok(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for n in ["allowed", "signature", "krl", "revoked.pub"] {
            let _ = fs::remove_file(self.0.join(n));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
pub(crate) fn command(program: &str) -> Command {
    let mut c = Command::new("/usr/bin/timeout");
    c.args(["--kill-after=1s", "3s", program])
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    c
}
pub(crate) fn run(mut cmd: Command, input: &[u8]) -> Result<String, Error> {
    let mut child = cmd.spawn().map_err(|_| Error::Unavailable)?;
    let wrote = child
        .stdin
        .take()
        .ok_or(Error::Unavailable)?
        .write_all(input);
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or(Error::Unavailable)?
        .take(65537)
        .read_to_end(&mut output);
    let status = child.wait().map_err(|_| Error::Unavailable)?;
    if wrote.is_err() || read.is_err() || !status.success() {
        return Err(Error::Rejected);
    }
    if output.len() > 65536 {
        return Err(Error::Rejected);
    }
    String::from_utf8(output).map_err(|_| Error::Rejected)
}
fn validate_krl(bytes: &[u8], scratch: &Scratch) -> Result<PathBuf, Error> {
    if bytes.len() > KRL_LIMIT || !bytes.starts_with(b"SSHKRL\n\0") {
        return Err(Error::Input);
    }
    let path = scratch.write("krl", bytes)?;
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-Q", "-l", "-f"]).arg(&path);
    run(c, b"")?;
    Ok(path)
}
fn inventory(s: &Store) -> Result<(), Error> {
    for e in s.entries().map_err(store)? {
        let e = e.map_err(store)?;
        let name = e.file_name();
        if name != ANCHOR && name != KRL {
            return Err(Error::Store);
        }
    }
    Ok(())
}
fn publish(s: &Store, name: &str, bytes: &[u8]) -> Result<(), Error> {
    let stage = format!(".trust-stage-{}", local::random_hex().map_err(store)?);
    let mut f = s.create(&stage).map_err(store)?;
    f.write_all(bytes).map_err(store)?;
    f.sync_all().map_err(store)?;
    let link = s.link(&stage, name);
    drop(f);
    if let Err(e) = link {
        if e.kind() == io::ErrorKind::AlreadyExists {
            s.remove(&stage).map_err(store)?;
            s.sync().map_err(store)?;
        }
        return Err(Error::Store);
    }
    s.remove(&stage).map_err(store)?;
    s.sync().map_err(store)?;
    if s.read_bytes(name, KRL_LIMIT).map_err(store)? != bytes {
        return Err(Error::Store);
    }
    Ok(())
}
pub(crate) fn load_anchor(s: &Store) -> Result<(String, String), Error> {
    let text = s.read(ANCHOR).map_err(store)?;
    let (p, k) = text.split_once('\n').ok_or(Error::Store)?;
    if !principal(p) {
        return Err(Error::Store);
    }
    let key = ca_key(k).map_err(|_| Error::Store)?;
    if key != k {
        return Err(Error::Store);
    }
    Ok((p.into(), key))
}
pub fn anchor(path: &Path, p: &str, input: &str) -> Result<(), Error> {
    if !principal(p) {
        return Err(Error::Input);
    }
    let key = ca_key(input)?;
    let s = Store::open(path).map_err(store)?;
    inventory(&s)?;
    publish(&s, ANCHOR, format!("{p}\n{key}").as_bytes())
}
pub fn import_krl(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let s = Store::open(path).map_err(store)?;
    inventory(&s)?;
    load_anchor(&s)?;
    let scratch = Scratch::new()?;
    validate_krl(bytes, &scratch)?;
    publish(&s, KRL, bytes)
}
pub fn status(path: &Path) -> Result<bool, Error> {
    let s = Store::open(path).map_err(store)?;
    inventory(&s)?;
    load_anchor(&s)?;
    match s.read_bytes(KRL, KRL_LIMIT) {
        Ok(bytes) => {
            validate_krl(&bytes, &Scratch::new()?)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::Store),
    }
}
fn time(s: &str) -> Result<i64, Error> {
    if s.len() != 19
        || !s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            _ => b.is_ascii_digit(),
        })
    {
        return Err(Error::Profile);
    }
    let mut c = command("/usr/bin/date");
    c.args(["-u", "-d", s, "+%s"]);
    let o = run(c, b"").map_err(|_| Error::Profile)?;
    o.trim_end().parse().map_err(|_| Error::Profile)
}
fn profile(text: &str, p: &str) -> Result<(), Error> {
    let l: Vec<_> = text.lines().map(str::trim).collect();
    // The two lines must describe the same key type.
    let subject = [
        (credential::ED25519_CERT, "ED25519-CERT"),
        (credential::P256_CERT, "ECDSA-CERT"),
    ]
    .iter()
    .any(|(name, label)| {
        l.len() == 10
            && l[1] == format!("Type: {name} user certificate")
            && l[2].starts_with(&format!("Public key: {label} SHA256:"))
    });
    if !subject
        || l[0] != "/dev/stdin:"
        || !l[3].starts_with("Signing CA: ED25519 SHA256:")
        || !l[3].ends_with("(using ssh-ed25519)")
        || !l[4]
            .strip_prefix("Key ID: \"")
            .and_then(|v| v.strip_suffix('"'))
            .is_some_and(principal)
        || !l[5]
            .strip_prefix("Serial: ")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        || l[7] != "Principals:"
        || l[8] != p
        || l[9] != "Critical Options: (none)"
    {
        // extension line checked below in exact layout
        return Err(Error::Profile);
    }
    Ok(())
}
pub(crate) fn cert_profile(text: &str, p: &str) -> Result<(i64, i64), Error> {
    let (prefix, ext) = text.rsplit_once('\n').ok_or(Error::Profile)?; // trailing LF required
    if !ext.is_empty() {
        return Err(Error::Profile);
    }
    let (base, last) = prefix.rsplit_once('\n').ok_or(Error::Profile)?;
    if last.trim() != "Extensions: (none)" {
        return Err(Error::Profile);
    }
    profile(base, p)?;
    let valid = base
        .lines()
        .nth(6)
        .and_then(|l| l.trim().strip_prefix("Valid: from "))
        .and_then(|l| l.split_once(" to "))
        .ok_or(Error::Profile)?;
    let (start, end) = (time(valid.0)?, time(valid.1)?);
    if !end
        .checked_sub(start)
        .is_some_and(|v| (1..=1800).contains(&v))
    {
        return Err(Error::Profile);
    }
    Ok((start, end))
}
pub(crate) const FLOW_NAMESPACE: &str = "goreecloud-passwordless-certflow-v1";
fn snapshot_id(p: &str, key: &str, krl: &[u8]) -> Result<String, Error> {
    let mut data = format!("goreecloud-passwordless-trust-v1\n{p}\n{key}").into_bytes();
    data.extend_from_slice(krl);
    let output = run(command("/usr/bin/sha256sum"), &data)?;
    let value = output.strip_suffix("  -\n").ok_or(Error::Store)?;
    if !challenge(value) {
        return Err(Error::Store);
    }
    Ok(value.into())
}
pub(crate) fn snapshot(path: &Path, p: &str) -> Result<String, Error> {
    let s = Store::open(path).map_err(store)?;
    inventory(&s)?;
    let (expected, key) = load_anchor(&s)?;
    if expected != p {
        return Err(Error::Rejected);
    }
    let krl = s.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    validate_krl(&krl, &Scratch::new()?)?;
    snapshot_id(&expected, &key, &krl)
}
const SUCCESSOR_MARKER: &str = ".trust-successor-pending";
fn version(path: &Path) -> Result<u64, Error> {
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-Q", "-l", "-f"]).arg(path);
    let report = run(c, b"")?;
    let v = report
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("# KRL version "))
        .ok_or(Error::Profile)?;
    let n = v.parse::<u64>().map_err(|_| Error::Profile)?;
    if n.to_string() != v {
        return Err(Error::Profile);
    }
    Ok(n)
}
pub struct Revision {
    pub digest: String,
    pub version: u64,
}
pub fn revision(path: &Path, p: &str) -> Result<Revision, Error> {
    let s = Store::open(path).map_err(store)?;
    revision_store(&s, p)
}
pub(crate) fn revision_store(s: &Store, p: &str) -> Result<Revision, Error> {
    inventory(s)?;
    let (expected, key) = load_anchor(s)?;
    if expected != p {
        return Err(Error::Rejected);
    }
    let krl = s.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    let scratch = Scratch::new()?;
    let file = validate_krl(&krl, &scratch)?;
    Ok(Revision {
        digest: snapshot_id(&expected, &key, &krl)?,
        version: version(&file)?,
    })
}
// Compare exactly one nominated addition in the deliberately restricted
// explicit bare key profile. Existing general KRL readers are unchanged.
pub struct AdditiveProof {
    pub old_count: usize,
    pub new_count: usize,
    pub version: u64,
    /// Short fixed name of the added key type.
    pub key_type: &'static str,
}
pub fn prove(
    old: &Path,
    new: &Path,
    p: &str,
    old_digest: &str,
    new_digest: &str,
    revoked: &str,
) -> Result<AdditiveProof, Error> {
    if !principal(p) || !challenge(old_digest) || !challenge(new_digest) {
        return Err(Error::Input);
    }
    let nominated = subject_key(revoked)?;
    let a = Store::open(old).map_err(store)?;
    let b = Store::open(new).map_err(store)?;
    prove_store(&a, &b, p, old_digest, new_digest, &nominated, None)
}
pub(crate) fn prove_store(
    a: &Store,
    b: &Store,
    p: &str,
    old_digest: &str,
    new_digest: &str,
    nominated: &str,
    reviewer: Option<&str>,
) -> Result<AdditiveProof, Error> {
    if a.identity().map_err(store)? == b.identity().map_err(store)? {
        return Err(Error::Input);
    }
    inventory(a)?;
    inventory(b)?;
    let anchor = load_anchor(a)?;
    if anchor.0 != p || load_anchor(b)? != anchor {
        return Err(Error::Rejected);
    }
    let prior = a.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    let next = b.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    if snapshot_id(&anchor.0, &anchor.1, &prior)? != old_digest
        || snapshot_id(&anchor.0, &anchor.1, &next)? != new_digest
    {
        return Err(Error::Rejected);
    }
    let old_set = crate::trustproof::parse(&prior)?;
    let new_set = crate::trustproof::parse(&next)?;
    let sa = Scratch::new()?;
    let sb = Scratch::new()?;
    if version(&validate_krl(&prior, &sa)?)? != old_set.version
        || version(&validate_krl(&next, &sb)?)? != new_set.version
    {
        return Err(Error::Profile);
    }
    if old_set.version.checked_add(1) != Some(new_set.version)
        || !old_set.keys.is_subset(&new_set.keys)
        || new_set.keys.len() != old_set.keys.len() + 1
    {
        return Err(Error::Rejected);
    }
    if let Some(reviewer) = reviewer {
        let blob = crate::trustproof::wire_key(reviewer)?;
        if new_set.keys.contains(&blob) || reviewer == anchor.1 {
            return Err(Error::Rejected);
        }
    }
    let added = new_set
        .keys
        .difference(&old_set.keys)
        .next()
        .ok_or(Error::Rejected)?;
    if *added != crate::trustproof::wire_key(nominated)? {
        return Err(Error::Rejected);
    }
    inventory(a)?;
    inventory(b)?;
    if load_anchor(a)? != anchor
        || load_anchor(b)? != anchor
        || a.read_bytes(KRL, KRL_LIMIT).map_err(store)? != prior
        || b.read_bytes(KRL, KRL_LIMIT).map_err(store)? != next
    {
        return Err(Error::Store);
    }
    Ok(AdditiveProof {
        old_count: old_set.keys.len(),
        new_count: new_set.keys.len(),
        version: new_set.version,
        key_type: if nominated.starts_with(credential::P256) {
            "p256"
        } else {
            "ed25519"
        },
    })
}
pub fn successor(
    old: &Path,
    new: &Path,
    p: &str,
    expected_digest: &str,
    revoked: &str,
) -> Result<Revision, Error> {
    successor_observed(old, new, p, expected_digest, revoked, |_| {})
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuccessorBoundary {
    MarkerSynced,
    AnchorPublished,
    KrlPublished,
    Readback,
    MarkerRemoved,
    DirectorySynced,
}
pub(crate) fn successor_observed(
    old: &Path,
    new: &Path,
    p: &str,
    expected_digest: &str,
    revoked: &str,
    observe: impl Fn(SuccessorBoundary),
) -> Result<Revision, Error> {
    if !principal(p) || !challenge(expected_digest) {
        return Err(Error::Input);
    }
    // Deliberately accept only one canonical bare public key (not KRL instructions).
    let revoked = subject_key(revoked)?;
    let source = Store::open(old).map_err(store)?;
    inventory(&source)?;
    let (expected, key) = load_anchor(&source)?;
    if expected != p {
        return Err(Error::Rejected);
    }
    let prior = source.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    if snapshot_id(&expected, &key, &prior)? != expected_digest {
        return Err(Error::Rejected);
    }
    let scratch = Scratch::new()?;
    let krl = validate_krl(&prior, &scratch)?;
    let next = version(&krl)?.checked_add(1).ok_or(Error::Profile)?;
    let input = scratch.write("revoked.pub", revoked.as_bytes())?;
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-k", "-u", "-z", &next.to_string(), "-f"])
        .arg(&krl)
        .arg(input);
    run(c, b"")?;
    let mut bytes = Vec::new();
    fs::File::open(&krl)
        .map_err(store)?
        .take((KRL_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(store)?;
    let validated = Scratch::new()?;
    let validated_file = validate_krl(&bytes, &validated)?;
    if version(&validated_file)? != next {
        return Err(Error::Profile);
    }
    let digest = snapshot_id(&expected, &key, &bytes)?;
    inventory(&source)?;
    if load_anchor(&source)? != (expected.clone(), key.clone())
        || source.read_bytes(KRL, KRL_LIMIT).map_err(store)? != prior
    {
        return Err(Error::Store);
    }
    let dest = Store::open(new).map_err(store)?;
    if dest.entries().map_err(store)?.next().is_some() {
        return Err(Error::Store);
    }
    // A retained marker makes a partially staged successor unusable by all ordinary readers.
    let mut marker = dest.create(SUCCESSOR_MARKER).map_err(store)?;
    marker
        .write_all(format!("parent={expected_digest}\n").as_bytes())
        .map_err(store)?;
    marker.sync_all().map_err(store)?;
    dest.sync().map_err(store)?;
    observe(SuccessorBoundary::MarkerSynced);
    for e in dest.entries().map_err(store)? {
        if e.map_err(store)?.file_name() != SUCCESSOR_MARKER {
            return Err(Error::Store);
        }
    }
    publish(&dest, ANCHOR, format!("{expected}\n{key}").as_bytes())?;
    observe(SuccessorBoundary::AnchorPublished);
    publish(&dest, KRL, &bytes)?;
    observe(SuccessorBoundary::KrlPublished);
    if load_anchor(&dest)? != (expected, key)
        || dest.read_bytes(KRL, KRL_LIMIT).map_err(store)? != bytes
    {
        return Err(Error::Store);
    }
    observe(SuccessorBoundary::Readback);
    dest.remove(SUCCESSOR_MARKER).map_err(store)?;
    observe(SuccessorBoundary::MarkerRemoved);
    dest.sync().map_err(store)?;
    observe(SuccessorBoundary::DirectorySynced);
    inventory(&dest)?;
    Ok(Revision {
        digest,
        version: next,
    })
}
fn fingerprint(key: &str) -> Result<String, Error> {
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-l", "-E", "sha256", "-f", "/dev/stdin"]);
    let out = run(c, key.as_bytes())?;
    let mut parts = out.split_ascii_whitespace();
    if parts.next() != Some("256") {
        return Err(Error::Profile);
    }
    let f = parts.next().ok_or(Error::Profile)?;
    if !f.strip_prefix("SHA256:").is_some_and(|v| {
        v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    }) {
        return Err(Error::Profile);
    }
    Ok(f.into())
}
pub(crate) struct FlowBinding<'a> {
    pub snapshot: &'a str,
    pub subject: &'a str,
    pub message: &'a str,
    pub managed: bool,
}
pub fn verify(path: &Path, p: &str, nonce: &str, sig: &str) -> Result<(), Error> {
    if !principal(p) || !challenge(nonce) {
        return Err(Error::Input);
    }
    verify_inner(
        path,
        p,
        &format!("principal={p}\nchallenge={nonce}\n"),
        sig,
        None,
    )
}
pub(crate) fn verify_flow(
    path: &Path,
    p: &str,
    sig: &str,
    binding: FlowBinding<'_>,
) -> Result<(), Error> {
    verify_inner(path, p, binding.message, sig, Some(&binding))
}
fn verify_inner(
    path: &Path,
    p: &str,
    message: &str,
    sig: &str,
    binding: Option<&FlowBinding<'_>>,
) -> Result<(), Error> {
    if !principal(p) {
        return Err(Error::Input);
    }
    let namespace = if binding.is_some_and(|b| b.managed) {
        "goreecloud-passwordless-managed-v1"
    } else if binding.is_some() {
        FLOW_NAMESPACE
    } else {
        NAMESPACE
    };
    proof::validate_signature(sig).map_err(|_| Error::Input)?;
    let s = Store::open(path).map_err(store)?;
    inventory(&s)?;
    let (expected, key) = load_anchor(&s)?;
    if expected != p {
        return Err(Error::Rejected);
    }
    let krl = s.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
    if let Some(b) = binding {
        if snapshot_id(&expected, &key, &krl)? != b.snapshot {
            return Err(Error::Rejected);
        }
    }
    let scratch = Scratch::new()?;
    let revocations = validate_krl(&krl, &scratch)?;
    let allowed = scratch.write(
        "allowed",
        format!("{p} cert-authority,namespaces=\"{namespace}\" {key}").as_bytes(),
    )?;
    let signature = scratch.write("signature", sig.as_bytes())?;
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-Y", "verify", "-O", "print-pubkey", "-f"])
        .arg(allowed)
        .args(["-I", p, "-n", namespace, "-s"])
        .arg(signature)
        .arg("-r")
        .arg(revocations);
    let result = run(c, message.as_bytes())?;
    let mut l = result.lines();
    let good = l.next().ok_or(Error::Rejected)?;
    let cert = l.next().ok_or(Error::Rejected)?;
    let (alg, _, cert) =
        credential::normalize(cert, Kind::Certificate).map_err(|_| Error::Profile)?;
    let label = match alg {
        credential::ED25519_CERT => "ED25519-CERT",
        credential::P256_CERT => "ECDSA-CERT",
        _ => return Err(Error::Profile),
    };
    if !good.starts_with(&format!(
        "Good \"{namespace}\" signature for {p} with {label} key SHA256:"
    )) || l.next().is_some()
    {
        return Err(Error::Profile);
    }
    let mut c = command("/usr/bin/ssh-keygen");
    c.args(["-L", "-f", "/dev/stdin"]);
    let report = run(c, cert.as_bytes())?;
    let (start, end) = cert_profile(&report, p)?;
    if let Some(b) = binding {
        let expected = fingerprint(&format!("{}\n", b.subject))?;
        let actual = fingerprint(&cert)?;
        if expected != actual {
            return Err(Error::Rejected);
        }
    }
    // Verify snapshot still present and exact, not a freshness claim.
    inventory(&s)?;
    if load_anchor(&s)? != (expected, key) || s.read_bytes(KRL, KRL_LIMIT).map_err(store)? != krl {
        return Err(Error::Store);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Profile)?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| Error::Profile)?;
    if now < start || now >= end {
        return Err(Error::Profile);
    }
    Ok(())
}

pub(crate) fn diagnostic_record(s: &Store, n: &str) -> bool {
    match n {
        ANCHOR => load_anchor(s).is_ok(),
        KRL => (|| {
            let bytes = s.read_bytes(KRL, KRL_LIMIT).map_err(store)?;
            validate_krl(&bytes, &Scratch::new()?)?;
            Ok::<(), Error>(())
        })()
        .is_ok(),
        _ => false,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forged_report_lines_are_refused() {
        let report = |id: &str, valid: &str, names: &str| {
            format!(
                "/dev/stdin:\n        Type: ssh-ed25519-cert-v01@openssh.com user certificate\n        \
                 Public key: ED25519-CERT SHA256:x\n        \
                 Signing CA: ED25519 SHA256:x (using ssh-ed25519)\n        \
                 Key ID: \"{id}\"\n        Serial: 0\n        Valid: {valid}\n        \
                 Principals: {names}\n        Critical Options: (none)\n        \
                 Extensions: (none)\n"
            )
        };
        let good = "from 2026-12-23T00:00:00 to 2026-12-23T00:01:00";
        let me = "\n                me";
        let (start, end) = cert_profile(&report("fixture", good, me), "me").unwrap();
        assert_eq!(end - start, 60);
        let serial = "fixture\"\n        Serial: 0";
        let full = format!("{serial}\n        Valid: {good}\n        Principals:{me}");
        let closed =
            format!("{full}\n        Critical Options: (none)\n        Extensions: (none)");
        for id in [serial, &full, &closed] {
            for names in [me, "(none)"] {
                for valid in [good, "forever"] {
                    assert!(cert_profile(&report(id, valid, names), "me").is_err());
                }
            }
        }
        let extra = format!("{me}\n        Critical Options: (none)\n        Extensions: (none)");
        for (valid, names) in [("forever", me), (good, "(none)"), (good, &extra)] {
            assert!(cert_profile(&report("fixture", valid, names), "me").is_err());
        }
    }
}
