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
pub(crate) struct Entry {
    pub(crate) version: u64,
    pub(crate) snapshot: String,
    previous: String,
    pub(crate) hash: String,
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

// Coordinated additive revocation. Preserve the existing ledger -> authority
// lock order. Both stores stay blocked on indeterminate publication failure.
pub struct Revoke<'a> {
    pub authority: &'a Path,
    pub old: &'a Path,
    pub new: &'a Path,
    pub head: &'a str,
    pub digest: &'a str,
    pub key: &'a str,
}
pub fn revoke(path: &Path, c: &Revoke<'_>) -> Result<Summary, Error> {
    revoke_with(path, c, write)
}
fn revoke_with(
    path: &Path,
    c: &Revoke<'_>,
    publish: impl FnOnce(&Store, &Ledger, bool) -> Result<(), Error>,
) -> Result<Summary, Error> {
    let mut publish = Some(publish);

    if !hex(c.head) || !hex(c.digest) {
        return Err(Error::Input);
    }
    locked(path, |s| {
        let mut l = load(s)?;
        if l.summary()?.head != c.head {
            return Err(Error::Conflict);
        }
        if l.entries.len() == LIMIT {
            return Err(Error::Limit);
        }
        authority::advance_recorded(
            c.authority,
            c.old,
            c.new,
            c.digest,
            c.key,
            |a, successor| {
                if !successor {
                    let last = l.entries.last().ok_or(authority::Error::Store)?;
                    if a.id != l.id || a.version != last.version || a.digest != last.snapshot {
                        return Err(authority::Error::Conflict);
                    }
                    return Ok(());
                }
                l.append(a).map_err(|_| authority::Error::Store)?;
                publish.take().ok_or(authority::Error::Store)?(s, &l, true)
                    .map_err(|_| authority::Error::Store)
            },
        )
        .map_err(observe_error)?;
        l.summary()
    })
}

// Read-only observation of the last two entries; full chain is validated.
pub(crate) fn recovery_tail(s: &Store) -> Result<(String, Entry, Option<Entry>), Error> {
    let l = load(s)?;
    let last = l.entries.last().ok_or(Error::Store)?.clone();
    let previous = l.entries.len().checked_sub(2).map(|i| l.entries[i].clone());
    Ok((l.id, last, previous))
}

#[cfg(test)]
mod coordinated_tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf, process::Command};
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "gc-pw-coordinated-test-{}",
                local::random_hex().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
        fn dir(&self, n: &str) -> PathBuf {
            let p = self.0.join(n);
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            p
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn failed_ledger_publication_retains_both_markers() {
        let t = Temp::new();
        let old = t.dir("old");
        let next = t.dir("next");
        let auth = t.dir("auth");
        let ledger = t.dir("ledger");
        let ca = t.0.join("ca");
        let krl = t.0.join("fixture.krl");
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ca)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-k", "-f"])
            .arg(&krl)
            .arg("/dev/null")
            .status()
            .unwrap()
            .success());
        let key = fs::read_to_string(ca.with_extension("pub")).unwrap();
        trust::anchor(&old, "fixture", &key).unwrap();
        trust::import_krl(&old, &fs::read(krl).unwrap()).unwrap();
        let prior = trust::revision(&old, "fixture").unwrap();
        authority::init(&auth, &old, "fixture", &prior.digest).unwrap();
        let head = init(&ledger, &auth, &old).unwrap().head;
        let before_auth = fs::read(auth.join("authority.conf")).unwrap();
        let c = Revoke {
            authority: &auth,
            old: &old,
            new: &next,
            head: &head,
            digest: &prior.digest,
            key: &key,
        };
        // Simulate a failure after the ledger file has been published/read back,
        // before the authority record can be advanced. No runtime fault switch.
        let result = revoke_with(&ledger, &c, |s, l, replace| {
            write(s, l, replace)?;
            Err(Error::Store)
        });
        assert!(matches!(result, Err(Error::Store)));
        assert_eq!(fs::read(auth.join("authority.conf")).unwrap(), before_auth);
        assert!(auth.join(".authority-lock").exists());
        assert!(ledger.join(".ledger-lock").exists());
        assert!(authority::status(&auth).is_err());
        assert!(status(&ledger).is_err());
        assert_eq!(
            trust::revision(&next, "fixture").unwrap().version,
            prior.version + 1
        );
        let actual = load(&Store::open(&ledger).unwrap())
            .unwrap()
            .summary()
            .unwrap();
        assert_eq!(actual.version, prior.version + 1);
        assert_ne!(actual.head, head);
        let r = crate::recovery::reconcile(&ledger, &auth, &old, &next, &head).unwrap();
        assert_eq!(r.status, "ledger_ahead");
        assert!(r.authority_marker && r.ledger_marker && r.prior_head_matched && !r.unobstructed());
        assert_eq!(fs::read(auth.join("authority.conf")).unwrap(), before_auth);
        assert!(auth.join(".authority-lock").exists());
        assert!(ledger.join(".ledger-lock").exists());
    }
}
