//! Explicit owner-local active revision authority, not distributed trust.
use crate::{
    freshguard::Boundary,
    local::{self, Store},
    registry, trust,
};
use std::{io::Write, path::Path};
const STATE: &str = "authority.conf";
const LOCK: &str = ".authority-lock";
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Store,
    Conflict,
    Busy,
    Verification,
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_authority_input",
            Self::Store => "authority_indeterminate",
            Self::Conflict => "authority_revision_conflict",
            Self::Busy => "authority_busy_or_interrupted",
            Self::Verification => "authority_verification_rejected",
        }
    }
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub id: String,
    pub principal: String,
    pub digest: String,
    pub version: u64,
}
impl State {
    pub(crate) fn encode(&self) -> String {
        format!(
            "schema=1\nid={}\nprincipal={}\ndigest={}\nversion={}\n",
            self.id, self.principal, self.digest, self.version
        )
    }
    fn decode(s: &str) -> Result<Self, Error> {
        let mut l = s.lines();
        if l.next() != Some("schema=1") {
            return Err(Error::Store);
        }
        let id = l
            .next()
            .and_then(|v| v.strip_prefix("id="))
            .ok_or(Error::Store)?;
        let principal = l
            .next()
            .and_then(|v| v.strip_prefix("principal="))
            .ok_or(Error::Store)?;
        let digest = l
            .next()
            .and_then(|v| v.strip_prefix("digest="))
            .ok_or(Error::Store)?;
        let version = l
            .next()
            .and_then(|v| v.strip_prefix("version="))
            .and_then(|v| v.parse().ok())
            .ok_or(Error::Store)?;
        let r = Self {
            id: id.into(),
            principal: principal.into(),
            digest: digest.into(),
            version,
        };
        if !hex(id) || !hex(digest) || !trust::principal(principal) || r.encode() != s {
            return Err(Error::Store);
        }
        Ok(r)
    }
}
fn inventory(s: &Store) -> Result<(), Error> {
    for e in s.entries().map_err(|_| Error::Store)? {
        let n = e.map_err(|_| Error::Store)?.file_name();
        if n != STATE && n != LOCK {
            return Err(Error::Store);
        }
    }
    Ok(())
}
pub(crate) fn load(s: &Store) -> Result<State, Error> {
    State::decode(&s.read(STATE).map_err(|_| Error::Store)?)
}
fn write(s: &Store, r: &State, replace: bool) -> Result<(), Error> {
    write_observed(s, r, replace, |_| {})
}
fn write_observed(
    s: &Store,
    r: &State,
    replace: bool,
    observe: impl Fn(Boundary),
) -> Result<(), Error> {
    let stage = format!(
        ".authority-stage-{}",
        local::random_hex().map_err(|_| Error::Store)?
    );
    let mut f = s.create(&stage).map_err(|_| Error::Store)?;
    f.write_all(r.encode().as_bytes())
        .map_err(|_| Error::Store)?;
    f.sync_all().map_err(|_| Error::Store)?;
    drop(f);
    observe(Boundary::StageSynced);
    if replace {
        s.replace(&stage, STATE).map_err(|_| Error::Store)?;
        observe(Boundary::Renamed);
    } else {
        s.link(&stage, STATE).map_err(|_| Error::Store)?;
        s.remove(&stage).map_err(|_| Error::Store)?;
    }
    s.sync().map_err(|_| Error::Store)?;
    observe(Boundary::DirectorySynced);
    if load(s)? != *r {
        return Err(Error::Store);
    }
    observe(Boundary::Readback);
    Ok(())
}
fn locked<T>(path: &Path, op: impl FnOnce(&Store) -> Result<T, Error>) -> Result<T, Error> {
    locked_observed(path, op, |_| {})
}
fn locked_observed<T>(
    path: &Path,
    op: impl FnOnce(&Store) -> Result<T, Error>,
    observe: impl Fn(Boundary),
) -> Result<T, Error> {
    let s = Store::open(path).map_err(|_| Error::Store)?;
    let mut f = s.create(LOCK).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::Busy
        } else {
            Error::Store
        }
    })?;
    f.write_all(b"authority-operation-v1\n")
        .map_err(|_| Error::Store)?;
    f.sync_all().map_err(|_| Error::Store)?;
    s.sync().map_err(|_| Error::Store)?;
    drop(f);
    observe(Boundary::MarkerSynced);
    inventory(&s)?;
    let r = op(&s);
    if matches!(r, Err(Error::Store)) {
        return r;
    }
    s.remove(LOCK).map_err(|_| Error::Store)?;
    observe(Boundary::LockRemoved);
    s.sync().map_err(|_| Error::Store)?;
    observe(Boundary::UnlockSynced);
    r
}
fn check(r: &State, path: &Path) -> Result<(), Error> {
    let v = trust::revision(path, &r.principal).map_err(|_| Error::Verification)?;
    if v.digest != r.digest || v.version != r.version {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub fn init(path: &Path, snapshot: &Path, p: &str, digest: &str) -> Result<State, Error> {
    if !hex(digest) || !trust::principal(p) {
        return Err(Error::Input);
    }
    let v = trust::revision(snapshot, p).map_err(|_| Error::Verification)?;
    if v.digest != digest {
        return Err(Error::Conflict);
    }
    locked(path, |s| {
        if s.entries()
            .map_err(|_| Error::Store)?
            .any(|e| e.map_or(true, |e| e.file_name() != LOCK))
        {
            return Err(Error::Conflict);
        }
        let r = State {
            id: local::random_hex().map_err(|_| Error::Store)?,
            principal: p.into(),
            digest: v.digest,
            version: v.version,
        };
        check(&r, snapshot)?;
        write(s, &r, false)?;
        Ok(r)
    })
}
pub fn status(path: &Path) -> Result<State, Error> {
    locked(path, load)
}
pub fn advance(
    path: &Path,
    old: &Path,
    new: &Path,
    digest: &str,
    key: &str,
) -> Result<State, Error> {
    advance_recorded(path, old, new, digest, key, |_, _| Ok(()))
}
// The caller may hold the ledger lock. Validate its prior state before
// staging, then record the successor before publishing the active record.
// Any recording/publication failure after staging retains the authority lock.
pub(crate) fn advance_recorded(
    path: &Path,
    old: &Path,
    new: &Path,
    digest: &str,
    key: &str,
    record: impl FnMut(&State, bool) -> Result<(), Error>,
) -> Result<State, Error> {
    advance_observed(path, old, new, digest, key, record, |_| {})
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdvanceBoundary {
    Lock(Boundary),
    Snapshot(trust::SuccessorBoundary),
    Publication(Boundary),
}
pub(crate) fn advance_observed(
    path: &Path,
    old: &Path,
    new: &Path,
    digest: &str,
    key: &str,
    mut record: impl FnMut(&State, bool) -> Result<(), Error>,
    observe: impl Fn(AdvanceBoundary),
) -> Result<State, Error> {
    if !hex(digest) {
        return Err(Error::Input);
    }
    locked_observed(
        path,
        |s| {
            let mut r = load(s)?;
            if r.digest != digest {
                return Err(Error::Conflict);
            }
            check(&r, old)?;
            record(&r, false)?;
            let v = trust::successor_observed(old, new, &r.principal, digest, key, |b| {
                observe(AdvanceBoundary::Snapshot(b))
            })
            .map_err(|_| Error::Verification)?;
            if r.version.checked_add(1) != Some(v.version) {
                return Err(Error::Store);
            }
            r.digest = v.digest;
            r.version = v.version;
            check(&r, new).map_err(|_| Error::Store)?;
            record(&r, true).map_err(|_| Error::Store)?;
            write_observed(s, &r, true, |b| observe(AdvanceBoundary::Publication(b)))?;
            Ok(r)
        },
        |b| observe(AdvanceBoundary::Lock(b)),
    )
}

pub fn issue(
    path: &Path,
    reg: &Path,
    snapshot: &Path,
    id: &str,
    session: &str,
    ttl: u64,
) -> Result<(String, String, String), Error> {
    locked(path, |s| {
        let r = load(s)?;
        check(&r, snapshot)?;
        let (nonce, digest) =
            registry::issue_managed(reg, snapshot, id, session, &r.principal, ttl, &r.id)
                .map_err(|_| Error::Verification)?;
        if digest != r.digest {
            return Err(Error::Store);
        }
        Ok((nonce, digest, r.id))
    })
}
pub fn verify(
    path: &Path,
    reg: &Path,
    snapshot: &Path,
    id: &str,
    session: &str,
    sig: &str,
) -> Result<(), Error> {
    locked(path, |s| {
        let r = load(s)?;
        check(&r, snapshot)?;
        registry::verify_managed(reg, snapshot, id, session, &r.principal, sig, &r.id)
            .map_err(|_| Error::Verification)?;
        check(&r, snapshot)?;
        Ok(())
    })
}

pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok()
}

// Observation holds the authority lock while the caller records evidence.
// Callback errors are separate from authority storage errors.
pub(crate) fn observe<T>(
    path: &Path,
    snapshot: &Path,
    op: impl FnOnce(&State) -> T,
) -> Result<T, Error> {
    locked(path, |s| {
        let r = load(s)?;
        check(&r, snapshot)?;
        Ok(op(&r))
    })
}
