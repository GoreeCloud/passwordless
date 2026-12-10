//! Local hash-linked observations of TrustAuthority; not an authority itself.
use crate::{
    authority,
    local::{self, Store},
    trust,
};
use std::{
    io::{self, Write},
    path::Path,
};
const NAME: &str = "trust-ledger.conf";
const LOCK: &str = ".ledger-lock";
const LIMIT: usize = 64;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Conflict,
    Limit,
    Store,
    Observation,
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Store
    }
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_ledger_input",
            Self::Conflict => "ledger_conflict",
            Self::Limit => "ledger_capacity_reached",
            Self::Store => "ledger_indeterminate",
            Self::Observation => "authority_observation_refused",
        }
    }
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    version: u64,
    snapshot: String,
    previous: String,
    hash: String,
}
#[derive(Debug, PartialEq, Eq)]
struct Ledger {
    id: String,
    entries: Vec<Entry>,
}
pub struct Summary {
    pub authority: String,
    pub head: String,
    pub version: u64,
    pub count: usize,
}
fn hash(id: &str, version: u64, snapshot: &str, previous: &str) -> Result<String, Error> {
    let frame=format!("goreecloud-passwordless-trust-ledger-v1\nauthority={id}\nversion={version}\nsnapshot={snapshot}\nprevious={previous}\n");
    let out = trust::run(trust::command("/usr/bin/sha256sum"), frame.as_bytes())
        .map_err(|_| Error::Store)?;
    out.strip_suffix("  -\n")
        .filter(|s| hex(s))
        .map(str::to_owned)
        .ok_or(Error::Store)
}
impl Ledger {
    fn encode(&self) -> String {
        let mut s = format!("trust-ledger=1\nauthority={}\n", self.id);
        for e in &self.entries {
            s.push_str(&format!(
                "{} {} {} {}\n",
                e.version, e.snapshot, e.previous, e.hash
            ));
        }
        s
    }
    fn decode(s: &str) -> Result<Self, Error> {
        let mut lines = s.lines();
        if lines.next() != Some("trust-ledger=1") {
            return Err(Error::Store);
        }
        let id = lines
            .next()
            .and_then(|s| s.strip_prefix("authority="))
            .filter(|s| hex(s))
            .ok_or(Error::Store)?;
        let mut l = Self {
            id: id.into(),
            entries: Vec::new(),
        };
        for line in lines {
            if l.entries.len() == LIMIT {
                return Err(Error::Store);
            }
            let f: Vec<_> = line.split(' ').collect();
            if f.len() != 4 || !f[1..].iter().all(|s| hex(s)) {
                return Err(Error::Store);
            }
            let v = f[0].parse::<u64>().map_err(|_| Error::Store)?;
            let prev = l.entries.last();
            if prev.is_some_and(|e| e.version.checked_add(1) != Some(v) || e.snapshot == f[1])
                || prev.map_or(ZERO, |e| e.hash.as_str()) != f[2]
                || hash(id, v, f[1], f[2])? != f[3]
            {
                return Err(Error::Store);
            }
            l.entries.push(Entry {
                version: v,
                snapshot: f[1].into(),
                previous: f[2].into(),
                hash: f[3].into(),
            });
        }
        if l.entries.is_empty() || l.encode() != s {
            return Err(Error::Store);
        }
        Ok(l)
    }
    fn append(&mut self, a: &authority::State) -> Result<(), Error> {
        if self.id != a.id {
            return Err(Error::Conflict);
        }
        if self.entries.len() == LIMIT {
            return Err(Error::Limit);
        }
        let prev = self.entries.last();
        if prev
            .is_some_and(|e| e.version.checked_add(1) != Some(a.version) || e.snapshot == a.digest)
        {
            return Err(Error::Conflict);
        }
        let previous = prev.map_or(ZERO, |e| e.hash.as_str()).to_owned();
        let hash = hash(&self.id, a.version, &a.digest, &previous)?;
        self.entries.push(Entry {
            version: a.version,
            snapshot: a.digest.clone(),
            previous,
            hash,
        });
        Ok(())
    }
    fn summary(&self) -> Result<Summary, Error> {
        let e = self.entries.last().ok_or(Error::Store)?;
        Ok(Summary {
            authority: self.id.clone(),
            head: e.hash.clone(),
            version: e.version,
            count: self.entries.len(),
        })
    }
}
fn load(s: &Store) -> Result<Ledger, Error> {
    Ledger::decode(&s.read(NAME)?)
}
fn locked<T>(path: &Path, op: impl FnOnce(&Store) -> Result<T, Error>) -> Result<T, Error> {
    let s = Store::open(path)?;
    let mut f = s.create(LOCK)?;
    f.write_all(b"ledger-operation-v1\n")?;
    f.sync_all()?;
    s.sync()?;
    drop(f);
    for e in s.entries()? {
        let n = e?.file_name();
        if n != NAME && n != LOCK {
            return Err(Error::Store);
        }
    }
    let result = op(&s);
    if matches!(result, Err(Error::Store)) {
        return result;
    }
    s.remove(LOCK)?;
    s.sync()?;
    result
}
fn write(s: &Store, l: &Ledger, replace: bool) -> Result<(), Error> {
    let stage = format!(".ledger-stage-{}", local::random_hex()?);
    let mut f = s.create(&stage)?;
    f.write_all(l.encode().as_bytes())?;
    f.sync_all()?;
    drop(f);
    if replace {
        s.replace(&stage, NAME)?;
    } else {
        s.link(&stage, NAME)?;
        s.remove(&stage)?;
    }
    s.sync()?;
    if load(s)? != *l {
        return Err(Error::Store);
    }
    Ok(())
}
pub fn init(path: &Path, auth: &Path, snap: &Path) -> Result<Summary, Error> {
    locked(path, |s| {
        if s.entries()?
            .any(|e| e.map_or(true, |e| e.file_name() != LOCK))
        {
            return Err(Error::Conflict);
        }
        // Hold authority lock through observation AND ledger publication.
        authority::observe(auth, snap, |a| {
            let mut l = Ledger {
                id: a.id.clone(),
                entries: Vec::new(),
            };
            l.append(a)?;
            write(s, &l, false)?;
            l.summary()
        })
        .map_err(observe_error)?
    })
}
pub fn append(path: &Path, auth: &Path, snap: &Path, expected: &str) -> Result<Summary, Error> {
    if !hex(expected) {
        return Err(Error::Input);
    }
    locked(path, |s| {
        let mut l = load(s)?;
        if l.summary()?.head != expected {
            return Err(Error::Conflict);
        }
        authority::observe(auth, snap, |a| {
            l.append(a)?;
            write(s, &l, true)?;
            l.summary()
        })
        .map_err(observe_error)?
    })
}
pub fn status(path: &Path) -> Result<Summary, Error> {
    locked(path, |s| load(s)?.summary())
}
pub fn verify(path: &Path, expected: &str) -> Result<Summary, Error> {
    if !hex(expected) {
        return Err(Error::Input);
    }
    locked(path, |s| {
        let r = load(s)?.summary()?;
        if r.head != expected {
            return Err(Error::Conflict);
        }
        Ok(r)
    })
}

fn observe_error(e: authority::Error) -> Error {
    if e == authority::Error::Store {
        Error::Store
    } else {
        Error::Observation
    }
}
pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok()
}

// Preserve ledger-before-authority lock order; verify exact active observation.
pub(crate) fn observe_current<T>(
    path: &Path,
    auth: &Path,
    snap: &Path,
    expected: &str,
    op: impl FnOnce(&authority::State, &Summary) -> T,
) -> Result<T, Error> {
    if !hex(expected) {
        return Err(Error::Input);
    }
    locked(path, |s| {
        let l = load(s)?;
        let summary = l.summary()?;
        let last = l.entries.last().ok_or(Error::Store)?;
        if summary.head != expected {
            return Err(Error::Conflict);
        }
        authority::observe(auth, snap, |a| {
            if a.id != l.id || a.version != last.version || a.digest != last.snapshot {
                return Err(Error::Conflict);
            }
            Ok(op(a, &summary))
        })
        .map_err(observe_error)?
    })
}
