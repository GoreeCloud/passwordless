//! Bounded owner-local policy history. Advisory, not authorization.
use crate::{
    local::{self, Store},
    policy::{self, Policy},
};
use std::{
    io::{self, Write},
    path::Path,
};
pub(crate) const NAME: &str = "policy-vault.conf";
pub const LIMIT: usize = 64;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Conflict,
    Weakening,
    Limit,
    Store,
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Store
    }
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_policy_input",
            Self::Conflict => "policy_revision_conflict",
            Self::Weakening => "policy_weakening_refused",
            Self::Limit => "policy_history_full",
            Self::Store => "policy_store_indeterminate",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revision {
    pub id: String,
    pub policy: Policy,
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn tighter(old: Policy, new: Policy) -> bool {
    new.certificate_ttl_seconds <= old.certificate_ttl_seconds
        && new.offline_ttl_seconds <= old.offline_ttl_seconds
}
fn encode(history: &[Revision]) -> String {
    let mut out = "policy-vault=1\n".to_owned();
    for r in history {
        out.push_str(&format!(
            "revision={}\n{}",
            r.id,
            policy::canonical(r.policy)
        ));
    }
    out
}
fn decode(input: &str) -> Result<Vec<Revision>, Error> {
    let mut lines = input.lines();
    if lines.next() != Some("policy-vault=1") {
        return Err(Error::Store);
    }
    let mut history: Vec<Revision> = Vec::new();
    while let Some(line) = lines.next() {
        let id = line
            .strip_prefix("revision=")
            .filter(|s| hex(s))
            .ok_or(Error::Store)?;
        if history.len() >= LIMIT || history.iter().any(|r| r.id == id) {
            return Err(Error::Store);
        }
        let mut raw = String::new();
        for _ in 0..6 {
            raw.push_str(lines.next().ok_or(Error::Store)?);
            raw.push('\n');
        }
        let p = policy::validate(&raw).map_err(|_| Error::Store)?;
        if history
            .last()
            .is_some_and(|r| !tighter(r.policy, p) || r.policy == p)
        {
            return Err(Error::Store);
        }
        history.push(Revision {
            id: id.into(),
            policy: p,
        });
    }
    if history.is_empty() || encode(&history) != input {
        return Err(Error::Store);
    }
    Ok(history)
}
pub(crate) fn read(s: &Store) -> Result<Vec<Revision>, Error> {
    decode(&s.read(NAME)?)
}
fn write(s: &Store, h: &[Revision], replace: bool) -> Result<(), Error> {
    let mut pending = s.create(".policy-vault-pending")?;
    pending.write_all(b"revision-publication-v1\n")?;
    pending.sync_all()?;
    s.sync()?;
    drop(pending);
    let stage = format!(".policy-vault-stage-{}", local::random_hex()?);
    let mut f = s.create(&stage)?;
    f.write_all(encode(h).as_bytes())?;
    f.sync_all()?;
    drop(f);
    if replace {
        s.replace(&stage, NAME)?;
    } else {
        s.link(&stage, NAME)?;
        s.remove(&stage)?;
    }
    s.sync()?;
    if read(s)? != h {
        return Err(Error::Store);
    }
    s.remove(".policy-vault-pending")?;
    s.sync()?;
    Ok(())
}
fn new_revision(p: Policy) -> Result<Revision, Error> {
    Ok(Revision {
        id: local::random_hex()?,
        policy: p,
    })
}
pub fn init(path: &Path, input: &str) -> Result<Revision, Error> {
    let p = policy::validate(input).map_err(|_| Error::Input)?;
    local::with_policy_lock(path, |s| {
        if local::policy_kind(s)?.is_some() {
            return Err(Error::Conflict);
        }
        let r = new_revision(p)?;
        write(s, std::slice::from_ref(&r), false)?;
        Ok(r)
    })
}
pub fn history(path: &Path) -> Result<Vec<Revision>, Error> {
    local::with_policy_lock(path, |s| {
        if local::policy_kind(s)? != Some(NAME) {
            return Err(Error::Conflict);
        }
        read(s)
    })
}
pub fn update(path: &Path, expected: &str, input: &str) -> Result<Revision, Error> {
    if !hex(expected) {
        return Err(Error::Input);
    }
    let p = policy::validate(input).map_err(|_| Error::Input)?;
    local::with_policy_lock(path, |s| {
        if local::policy_kind(s)? != Some(NAME) {
            return Err(Error::Conflict);
        }
        let mut h = read(s)?;
        let old = h.last().ok_or(Error::Store)?;
        if old.id != expected {
            return Err(Error::Conflict);
        }
        if !tighter(old.policy, p) {
            return Err(Error::Weakening);
        }
        if old.policy == p {
            return Err(Error::Conflict);
        }
        if h.len() >= LIMIT {
            return Err(Error::Limit);
        }
        let r = new_revision(p)?;
        if h.iter().any(|v| v.id == r.id) {
            return Err(Error::Store);
        }
        h.push(r.clone());
        write(s, &h, true)?;
        Ok(r)
    })
}
