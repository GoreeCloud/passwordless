//! Owner-local enrolled-key registry and single-use challenge lifecycle.
//! No authenticated identity, authorization, or production access decision.
use crate::{
    credential::{self, Kind},
    local::{self, Store},
    proof, trust,
};
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

const MAX_DEVICES: usize = 32;
const LOCK: &str = ".registry-lock";
const STAGE: &str = ".registry-stage-";
const PREFIX: &str = "device-";
const SUFFIX: &str = ".record";
pub const MAX_TTL: u64 = 120;
pub const NAMESPACE: &str = "goreecloud-passwordless-nonce-v1";
fn message(id: &str, session: &str, nonce: &str) -> String {
    format!("device={id}\nsession={session}\nnonce={nonce}\n")
}
// Ed25519 SSH public blob is 51 bytes, hence exactly 68 unpadded Base64 chars.
// OpenSSH validates the actual wire format; this only rejects alternate framing.
fn canonical_ed25519(s: &str) -> bool {
    s.strip_prefix("ssh-ed25519 ").is_some_and(|b| {
        b.len() == 68
            && b.bytes()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'+' | b'/'))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Input,
    Store,
    Busy,
    Limit,
    Duplicate,
    Missing,
    Revoked,
    NoChallenge,
    Expired,
    Context,
    Rejected,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Input => "invalid_registry_input",
            Self::Store => "registry_rejected_or_indeterminate",
            Self::Busy => "registry_busy_or_interrupted",
            Self::Limit => "registry_capacity_reached",
            Self::Duplicate => "device_key_already_registered",
            Self::Missing => "device_not_found",
            Self::Revoked => "device_revoked",
            Self::NoChallenge => "challenge_not_active",
            Self::Expired => "challenge_expired",
            Self::Context => "challenge_context_mismatch",
            Self::Rejected => "signature_rejected",
        }
    }
}
fn store(_: io::Error) -> Error {
    Error::Store
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn name(id: &str) -> Result<String, Error> {
    if !hex(id) {
        return Err(Error::Input);
    }
    Ok(format!("{PREFIX}{id}{SUFFIX}"))
}
fn key(input: &str) -> Result<String, Error> {
    let (algorithm, _, canonical) =
        credential::normalize(input, Kind::Key).map_err(|_| Error::Input)?;
    if algorithm != "ssh-ed25519" || !canonical_ed25519(canonical.trim_end()) {
        return Err(Error::Input);
    }
    credential::inspect(&canonical, Kind::Key).map_err(|_| Error::Input)?;
    Ok(canonical.trim_end().to_string())
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Active {
    session: String,
    nonce: String,
    boot: String,
    issued: u64,
    expires: u64,
    trust: Option<String>,
    authority: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    key: String,
    revoked: bool,
    active: Option<Active>,
}
fn boot_valid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
fn clock() -> Result<(String, u64), Error> {
    let mut boot = String::new();
    fs::File::open("/proc/sys/kernel/random/boot_id")
        .map_err(store)?
        .take(128)
        .read_to_string(&mut boot)
        .map_err(store)?;
    let boot = boot.trim_end();
    if !boot_valid(boot) {
        return Err(Error::Store);
    }
    let mut uptime = String::new();
    fs::File::open("/proc/uptime")
        .map_err(store)?
        .take(128)
        .read_to_string(&mut uptime)
        .map_err(store)?;
    let seconds = uptime.split_ascii_whitespace().next().ok_or(Error::Store)?;
    let (whole, frac) = seconds.split_once('.').ok_or(Error::Store)?;
    if frac.len() != 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Store);
    }
    let ticks = whole
        .parse::<u64>()
        .ok()
        .and_then(|v| v.checked_mul(100))
        .and_then(|v| v.checked_add(frac.parse().ok()?))
        .ok_or(Error::Store)?;
    Ok((boot.to_owned(), ticks))
}
impl Record {
    fn encode(&self) -> String {
        let mut s = format!("schema=1\nkey={}\nrevoked={}\n", self.key, self.revoked);
        if let Some(a) = &self.active {
            if let Some(t) = &a.trust {
                s.push_str(&format!("trust={t}\n"));
            }
            if let Some(a) = &a.authority {
                s.push_str(&format!("authority={a}\n"));
            }
            s.push_str(&format!(
                "session={}\nnonce={}\nboot={}\nissued={}\nexpires={}\n",
                a.session, a.nonce, a.boot, a.issued, a.expires
            ));
        } else {
            s.push_str("inactive=true\n");
        }
        s
    }
    fn decode(text: &str) -> Result<Self, Error> {
        let mut l = text.lines();
        if l.next() != Some("schema=1") {
            return Err(Error::Store);
        }
        let raw = l
            .next()
            .and_then(|s| s.strip_prefix("key="))
            .ok_or(Error::Store)?;
        let (alg, _, canon) = credential::normalize(raw, Kind::Key).map_err(|_| Error::Store)?;
        if alg != "ssh-ed25519" || canon.trim_end() != raw || !canonical_ed25519(raw) {
            return Err(Error::Store);
        }
        let revoked = match l.next() {
            Some("revoked=true") => true,
            Some("revoked=false") => false,
            _ => return Err(Error::Store),
        };
        let mut head = l.next().ok_or(Error::Store)?;
        let trust = if let Some(t) = head.strip_prefix("trust=") {
            if !hex(t) {
                return Err(Error::Store);
            }
            head = l.next().ok_or(Error::Store)?;
            Some(t.to_owned())
        } else {
            None
        };
        let authority = if let Some(a) = head.strip_prefix("authority=") {
            if !hex(a) || trust.is_none() {
                return Err(Error::Store);
            }
            head = l.next().ok_or(Error::Store)?;
            Some(a.to_owned())
        } else {
            None
        };
        let active = if head == "inactive=true" {
            if trust.is_some() {
                return Err(Error::Store);
            }
            None
        } else {
            let session = head.strip_prefix("session=").ok_or(Error::Store)?;
            let nonce = l
                .next()
                .and_then(|s| s.strip_prefix("nonce="))
                .ok_or(Error::Store)?;
            let boot = l
                .next()
                .and_then(|s| s.strip_prefix("boot="))
                .ok_or(Error::Store)?;
            let issued = l
                .next()
                .and_then(|s| s.strip_prefix("issued="))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error::Store)?;
            let expires = l
                .next()
                .and_then(|s| s.strip_prefix("expires="))
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Error::Store)?;
            if revoked
                || !hex(session)
                || !hex(nonce)
                || !boot_valid(boot)
                || expires
                    .checked_sub(issued)
                    .is_none_or(|d| d == 0 || d > MAX_TTL * 100)
            {
                return Err(Error::Store);
            }
            Some(Active {
                session: session.into(),
                nonce: nonce.into(),
                boot: boot.into(),
                issued,
                expires,
                trust,
                authority,
            })
        };
        let r = Self {
            key: raw.into(),
            revoked,
            active,
        };
        if l.next().is_some() || r.encode() != text {
            return Err(Error::Store);
        }
        Ok(r)
    }
}
struct Guard<'a> {
    s: &'a Store,
    armed: bool,
}
impl<'a> Guard<'a> {
    fn acquire(s: &'a Store) -> Result<Self, Error> {
        let mut f = s.create(LOCK).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Error::Busy
            } else {
                Error::Store
            }
        })?;
        let g = Self { s, armed: true };
        f.write_all(b"registry-operation-v1\n").map_err(store)?;
        f.sync_all().map_err(store)?;
        s.sync().map_err(store)?;
        Ok(g)
    }
    fn finish(mut self) -> Result<(), Error> {
        self.s.remove(LOCK).map_err(store)?;
        self.armed = false;
        self.s.sync().map_err(store)
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.s.remove(LOCK);
            let _ = self.s.sync();
        }
    }
}
fn inventory(s: &Store) -> Result<usize, Error> {
    let mut n = 0;
    for entry in s.entries().map_err(store)? {
        let entry = entry.map_err(store)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(Error::Store)?;
        if name == LOCK {
            continue;
        }
        if name.starts_with(STAGE) {
            return Err(Error::Busy);
        }
        let id = name
            .strip_prefix(PREFIX)
            .and_then(|v| v.strip_suffix(SUFFIX))
            .ok_or(Error::Store)?;
        if !hex(id) {
            return Err(Error::Store);
        }
        n += 1;
        if n > MAX_DEVICES {
            return Err(Error::Limit);
        }
        Record::decode(&s.read(name).map_err(store)?)?;
    }
    Ok(n)
}
fn with_store<T>(
    path: &Path,
    op: impl FnOnce(&Store, usize) -> Result<T, Error>,
) -> Result<T, Error> {
    let s = Store::open(path).map_err(store)?;
    let g = Guard::acquire(&s)?;
    let n = inventory(&s)?;
    let r = op(&s, n);
    if matches!(r, Err(Error::Store)) {
        let mut g = g;
        g.armed = false;
        return r;
    }
    g.finish()?;
    r
}
fn load(s: &Store, id: &str) -> Result<Record, Error> {
    let n = name(id)?;
    let raw = s.read(&n).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            Error::Missing
        } else {
            Error::Store
        }
    })?;
    Record::decode(&raw)
}
fn write(s: &Store, id: &str, r: &Record, replace: bool) -> Result<(), Error> {
    let n = name(id)?;
    let stage = format!("{STAGE}{}", local::random_hex().map_err(store)?);
    let mut f = s.create(&stage).map_err(store)?;
    // Leave any interrupted stage for explicit owner review; never remove ambiguity.
    (|| {
        f.write_all(r.encode().as_bytes()).map_err(store)?;
        f.sync_all().map_err(store)?;
        if replace {
            s.replace(&stage, &n).map_err(store)?;
        } else {
            s.link(&stage, &n).map_err(store)?;
            s.remove(&stage).map_err(store)?;
        }
        s.sync().map_err(store)?;
        if load(s, id)? != *r {
            return Err(Error::Store);
        }
        Ok(())
    })()
}
pub fn enroll(path: &Path, input: &str) -> Result<String, Error> {
    let key = key(input)?;
    with_store(path, |s, n| {
        for entry in s.entries().map_err(store)? {
            let entry = entry.map_err(store)?;
            let file = entry.file_name();
            let file = file.to_str().ok_or(Error::Store)?;
            if file == LOCK {
                continue;
            }
            if Record::decode(&s.read(file).map_err(store)?)?.key == key {
                return Err(Error::Duplicate);
            }
        }
        if n >= MAX_DEVICES {
            return Err(Error::Limit);
        }
        let id = local::random_hex().map_err(store)?;
        write(
            s,
            &id,
            &Record {
                key,
                revoked: false,
                active: None,
            },
            false,
        )?;
        Ok(id)
    })
}
pub fn revoke(path: &Path, id: &str) -> Result<(), Error> {
    with_store(path, |s, _| {
        let mut r = load(s, id)?;
        if r.revoked {
            return Err(Error::Revoked);
        }
        r.revoked = true;
        r.active = None;
        write(s, id, &r, true)
    })
}
pub fn status(path: &Path, id: &str) -> Result<(&'static str, bool), Error> {
    with_store(path, |s, _| {
        let r = load(s, id)?;
        Ok((
            if r.revoked { "revoked" } else { "registered" },
            r.active.is_some(),
        ))
    })
}
pub fn issue(path: &Path, id: &str, session: &str, ttl: u64) -> Result<String, Error> {
    issue_inner(path, id, session, ttl, None, None).map(|(n, _)| n)
}
pub fn issue_cert(
    path: &Path,
    trust_path: &Path,
    id: &str,
    session: &str,
    p: &str,
    ttl: u64,
) -> Result<(String, String), Error> {
    let snap = trust::snapshot(trust_path, p).map_err(|_| Error::Rejected)?;
    issue_inner(path, id, session, ttl, Some(snap), None)
}
pub(crate) fn issue_managed(
    path: &Path,
    trust_path: &Path,
    id: &str,
    session: &str,
    p: &str,
    ttl: u64,
    authority: &str,
) -> Result<(String, String), Error> {
    if !hex(authority) {
        return Err(Error::Input);
    }
    let snap = trust::snapshot(trust_path, p).map_err(|_| Error::Rejected)?;
    issue_inner(
        path,
        id,
        session,
        ttl,
        Some(snap),
        Some(authority.to_owned()),
    )
}
fn issue_inner(
    path: &Path,
    id: &str,
    session: &str,
    ttl: u64,
    trust: Option<String>,
    authority: Option<String>,
) -> Result<(String, String), Error> {
    if !hex(session) || !(1..=MAX_TTL).contains(&ttl) {
        return Err(Error::Input);
    }
    with_store(path, |s, _| {
        let mut r = load(s, id)?;
        if r.revoked {
            return Err(Error::Revoked);
        }
        let (boot, issued) = clock()?;
        let nonce = local::random_hex().map_err(store)?;
        let expires = issued.checked_add(ttl * 100).ok_or(Error::Store)?;
        r.active = Some(Active {
            session: session.into(),
            nonce: nonce.clone(),
            boot,
            issued,
            expires,
            trust: trust.clone(),
            authority,
        });
        write(s, id, &r, true)?;
        Ok((nonce, trust.unwrap_or_default()))
    })
}
pub fn verify(path: &Path, id: &str, session: &str, signature: &str) -> Result<(), Error> {
    verify_inner(path, id, session, signature, None)
}
pub fn verify_cert(
    path: &Path,
    trust_path: &Path,
    id: &str,
    session: &str,
    p: &str,
    signature: &str,
) -> Result<(), Error> {
    verify_inner(path, id, session, signature, Some((trust_path, p, None)))
}
pub(crate) fn verify_managed(
    path: &Path,
    trust_path: &Path,
    id: &str,
    session: &str,
    p: &str,
    signature: &str,
    authority: &str,
) -> Result<(), Error> {
    verify_inner(
        path,
        id,
        session,
        signature,
        Some((trust_path, p, Some(authority))),
    )
}
fn verify_inner(
    path: &Path,
    id: &str,
    session: &str,
    signature: &str,
    flow: Option<(&Path, &str, Option<&str>)>,
) -> Result<(), Error> {
    if !hex(session) || signature.len() > 16_384 {
        return Err(Error::Input);
    }
    with_store(path, |s, _| {
        let mut r = load(s, id)?;
        if r.revoked {
            return Err(Error::Revoked);
        }
        let a = r.active.take().ok_or(Error::NoChallenge)?;
        if a.session != session
            || a.trust.is_some() != flow.is_some()
            || a.authority.as_deref() != flow.and_then(|v| v.2)
        {
            return Err(Error::Context);
        }
        // Burn before verification, including failed attempts, and persist the state.
        write(s, id, &r, true)?;
        let (boot, now) = clock()?;
        if boot != a.boot || now < a.issued || now >= a.expires {
            return Err(Error::Expired);
        }
        let msg = message(id, session, &a.nonce);
        if let Some((trust_path, p, authority)) = flow {
            let snapshot = a.trust.as_deref().ok_or(Error::Context)?;
            let mut message = format!(
                "device={id}\nsession={session}\nnonce={}\ntrust={snapshot}\n",
                a.nonce
            );
            if let Some(a) = authority {
                message.push_str(&format!("authority={a}\n"));
            }
            trust::verify_flow(
                trust_path,
                p,
                signature,
                trust::FlowBinding {
                    snapshot,
                    subject: &r.key,
                    message: &message,
                    managed: authority.is_some(),
                },
            )
            .map_err(|_| Error::Rejected)?;
        } else {
            proof::verify_message(&format!("{}\n", r.key), &msg, signature, NAMESPACE)
                .map_err(|_| Error::Rejected)?;
        }
        // Recheck deadline after the verifier; lock prevents revocation interleaving.
        let (boot, now) = clock()?;
        if boot != a.boot || now < a.issued || now >= a.expires {
            return Err(Error::Expired);
        }
        Ok(())
    })
}

pub(crate) fn diagnostic_record(s: &Store, n: &str) -> bool {
    s.read(n).ok().is_some_and(|v| Record::decode(&v).is_ok())
}
