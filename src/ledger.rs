//! Local hash-linked observations of TrustAuthority; not an authority itself.
use crate::{
    authority,
    freshguard::Boundary,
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
    locked_observed(path, op, |_| {})
}
fn locked_observed<T>(
    path: &Path,
    op: impl FnOnce(&Store) -> Result<T, Error>,
    observe: impl Fn(Boundary),
) -> Result<T, Error> {
    let s = Store::open(path)?;
    let mut f = s.create(LOCK)?;
    f.write_all(b"ledger-operation-v1\n")?;
    f.sync_all()?;
    s.sync()?;
    drop(f);
    observe(Boundary::MarkerSynced);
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
    observe(Boundary::LockRemoved);
    s.sync()?;
    observe(Boundary::UnlockSynced);
    result
}
fn write(s: &Store, l: &Ledger, replace: bool) -> Result<(), Error> {
    write_observed(s, l, replace, |_| {})
}
fn write_observed(
    s: &Store,
    l: &Ledger,
    replace: bool,
    observe: impl Fn(Boundary),
) -> Result<(), Error> {
    let stage = format!(".ledger-stage-{}", local::random_hex()?);
    let mut f = s.create(&stage)?;
    f.write_all(l.encode().as_bytes())?;
    f.sync_all()?;
    drop(f);
    observe(Boundary::StageSynced);
    if replace {
        s.replace(&stage, NAME)?;
        observe(Boundary::Renamed);
    } else {
        s.link(&stage, NAME)?;
        s.remove(&stage)?;
    }
    s.sync()?;
    observe(Boundary::DirectorySynced);
    if load(s)? != *l {
        return Err(Error::Store);
    }
    observe(Boundary::Readback);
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

/// A strictly advancing pair of independently retained local checkpoints.
/// Neither a signed statement nor an access decision.
pub struct Continuity {
    pub prior_version: u64,
    pub current_version: u64,
    pub observed_advances: usize,
    pub entries: usize,
}
pub struct ContinuityPins<'a> {
    pub authority: &'a str,
    pub prior: &'a str,
    pub current: &'a str,
}

pub fn continuity(
    path: &Path,
    auth: &Path,
    snap: &Path,
    pins: &ContinuityPins<'_>,
) -> Result<Continuity, Error> {
    if ![pins.authority, pins.prior, pins.current]
        .iter()
        .all(|v| hex(v))
        || pins.prior == pins.current
    {
        return Err(Error::Input);
    }
    // Same lock order and active authority observation as existing proof.
    locked(path, |s| {
        let l = load(s)?;
        let last = l.entries.last().ok_or(Error::Store)?;
        if l.id != pins.authority || last.hash != pins.current {
            return Err(Error::Conflict);
        }
        let pos = l
            .entries
            .iter()
            .position(|e| e.hash == pins.prior)
            .filter(|i| *i < l.entries.len() - 1)
            .ok_or(Error::Conflict)?;
        let prior_version = l.entries[pos].version;
        let advances = l.entries.len() - pos - 1;
        if last.version.checked_sub(prior_version) != Some(advances as u64) {
            return Err(Error::Conflict);
        }
        authority::observe(auth, snap, |a| {
            if a.id != l.id || a.version != last.version || a.digest != last.snapshot {
                return Err(Error::Conflict);
            }
            // Recheck the ledger bytes while both cooperating locks are held.
            if load(s)? != l {
                return Err(Error::Store);
            }
            Ok(Continuity {
                prior_version,
                current_version: last.version,
                observed_advances: advances,
                entries: l.entries.len(),
            })
        })
        .map_err(observe_error)?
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
    revoke_observed(path, c, |_| {})
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RevokeBoundary {
    LedgerLock(Boundary),
    LedgerPublication(Boundary),
    Authority(authority::AdvanceBoundary),
}
fn revoke_observed(
    path: &Path,
    c: &Revoke<'_>,
    observe: impl Fn(RevokeBoundary),
) -> Result<Summary, Error> {
    revoke_inner(
        path,
        c,
        |s, l, replace| {
            write_observed(s, l, replace, |b| {
                observe(RevokeBoundary::LedgerPublication(b))
            })
        },
        &observe,
    )
}
#[cfg(test)]
fn revoke_with(
    path: &Path,
    c: &Revoke<'_>,
    publish: impl FnOnce(&Store, &Ledger, bool) -> Result<(), Error>,
) -> Result<Summary, Error> {
    revoke_inner(path, c, publish, &|_| {})
}
fn revoke_inner(
    path: &Path,
    c: &Revoke<'_>,
    publish: impl FnOnce(&Store, &Ledger, bool) -> Result<(), Error>,
    observe: &impl Fn(RevokeBoundary),
) -> Result<Summary, Error> {
    let mut publish = Some(publish);

    if !hex(c.head) || !hex(c.digest) {
        return Err(Error::Input);
    }
    locked_observed(
        path,
        |s| {
            let mut l = load(s)?;
            if l.summary()?.head != c.head {
                return Err(Error::Conflict);
            }
            if l.entries.len() == LIMIT {
                return Err(Error::Limit);
            }
            authority::advance_observed(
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
                |b| observe(RevokeBoundary::Authority(b)),
            )
            .map_err(observe_error)?;
            l.summary()
        },
        |b| observe(RevokeBoundary::LedgerLock(b)),
    )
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
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        path::PathBuf,
        process::Command,
    };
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

    #[test]
    #[ignore = "subprocess harness invoked by coordinated interruption matrix"]
    fn coordinated_child() {
        let Some(root) = std::env::var_os("GC_PW_TEST_COORDINATED_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
        assert!(root
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("gc-pw-coordinated-test-"))
            .is_some_and(hex));
        let fields = fs::read_to_string(root.join("context")).unwrap();
        let f: Vec<_> = fields.lines().collect();
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|v| hex(v)));
        let key = fs::read_to_string(root.join("revoked.pub")).unwrap();
        let c = Revoke {
            authority: &root.join("auth"),
            old: &root.join("old"),
            new: &root.join("next"),
            head: f[0],
            digest: f[1],
            key: &key,
        };
        let target = std::env::var("GC_PW_TEST_COORDINATED_PHASE").unwrap();
        let _ = revoke_observed(&root.join("ledger"), &c, |b| {
            // Capture proposal before authority publication, using the actual
            // ledger-ahead state. Retain outside all four test stores.
            if b == RevokeBoundary::LedgerPublication(Boundary::Renamed) {
                let path = root.join("ledger");
                let summary = load(&Store::open(&path).unwrap())
                    .unwrap()
                    .summary()
                    .unwrap();
                let successor = trust::revision(c.new, "fixture").unwrap();
                let context = crate::recovery::ForwardContext {
                    ledger: &path,
                    authority: c.authority,
                    old: c.old,
                    new: c.new,
                    prior_head: c.head,
                    next_head: &summary.head,
                    old_digest: c.digest,
                    new_digest: &successor.digest,
                };
                let plan = crate::recovery::forward_plan(&context, c.key).unwrap();
                let bytes = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n",
                    summary.head,
                    successor.digest,
                    plan.target_authority_sha256,
                    plan.ledger_receipt,
                    plan.old_receipt,
                    plan.new_receipt
                );
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(root.join("retained-plan"))
                    .unwrap();
                file.write_all(bytes.as_bytes()).unwrap();
                file.sync_all().unwrap();
            }
            if format!("{b:?}") == target {
                println!("COORDINATED_BOUNDARY {b:?}");
                std::io::stdout().flush().unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
                std::process::exit(97);
            }
        });
        panic!("requested coordinated boundary not reached");
    }
    #[test]
    fn coordinated_revocation_process_kill_matrix() {
        kill_matrix(&["-t", "ed25519"]);
    }
    #[test]
    fn coordinated_p256_revocation_process_kill_matrix() {
        kill_matrix(&["-t", "ecdsa", "-b", "256"]);
    }
    fn kill_matrix(revoked_type: &[&str]) {
        use crate::{
            freshguard::publication_tests::kill_child_at,
            recovery::{self, Kind},
            recoveryapprove,
        };
        use authority::AdvanceBoundary::{Lock, Publication, Snapshot};
        use std::process::Stdio;
        use trust::SuccessorBoundary as S;
        use RevokeBoundary::{Authority, LedgerLock, LedgerPublication};
        let phases = [
            LedgerLock(Boundary::MarkerSynced),
            Authority(Lock(Boundary::MarkerSynced)),
            Authority(Snapshot(S::MarkerSynced)),
            Authority(Snapshot(S::AnchorPublished)),
            Authority(Snapshot(S::KrlPublished)),
            Authority(Snapshot(S::Readback)),
            Authority(Snapshot(S::MarkerRemoved)),
            Authority(Snapshot(S::DirectorySynced)),
            LedgerPublication(Boundary::StageSynced),
            LedgerPublication(Boundary::Renamed),
            LedgerPublication(Boundary::DirectorySynced),
            LedgerPublication(Boundary::Readback),
            Authority(Publication(Boundary::StageSynced)),
            Authority(Publication(Boundary::Renamed)),
            Authority(Publication(Boundary::DirectorySynced)),
            Authority(Publication(Boundary::Readback)),
            Authority(Lock(Boundary::LockRemoved)),
            Authority(Lock(Boundary::UnlockSynced)),
            LedgerLock(Boundary::LockRemoved),
            LedgerLock(Boundary::UnlockSynced),
        ];
        for (i, phase) in phases.into_iter().enumerate() {
            let t = Temp::new();
            let old = t.dir("old");
            let next = t.dir("next");
            let auth = t.dir("auth");
            let ledger = t.dir("ledger");
            for (n, kind) in [("ca", &["-t", "ed25519"][..]), ("revoked", revoked_type)] {
                assert!(Command::new("/usr/bin/ssh-keygen")
                    .args(kind)
                    .args(["-q", "-N", "", "-f"])
                    .arg(t.0.join(n))
                    .status()
                    .unwrap()
                    .success());
            }
            let krl = t.0.join("fixture.krl");
            assert!(Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-k", "-f"])
                .arg(&krl)
                .arg("/dev/null")
                .status()
                .unwrap()
                .success());
            let ca = fs::read_to_string(t.0.join("ca.pub")).unwrap();
            let key = fs::read_to_string(t.0.join("revoked.pub")).unwrap();
            trust::anchor(&old, "fixture", &ca).unwrap();
            trust::import_krl(&old, &fs::read(krl).unwrap()).unwrap();
            let prior = trust::revision(&old, "fixture").unwrap();
            authority::init(&auth, &old, "fixture", &prior.digest).unwrap();
            let head = init(&ledger, &auth, &old).unwrap().head;
            let before_old = [
                fs::read(old.join("anchor.conf")).unwrap(),
                fs::read(old.join("revocations.krl")).unwrap(),
            ];
            fs::write(t.0.join("context"), format!("{head}\n{}\n", prior.digest)).unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ledger::coordinated_tests::coordinated_child",
                    "--nocapture",
                    "--ignored",
                ])
                .env("GC_PW_TEST_COORDINATED_ROOT", &t.0)
                .env("GC_PW_TEST_COORDINATED_PHASE", format!("{phase:?}"))
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            kill_child_at(child, format!("COORDINATED_BOUNDARY {phase:?}"));
            let retained = t.0.join("retained-plan");
            assert_eq!(retained.exists(), i >= 9, "{phase:?}");
            if i >= 9 {
                let bytes = fs::read_to_string(&retained).unwrap();
                let fields: Vec<_> = bytes.lines().collect();
                assert_eq!(fields.len(), 6);
                assert!(fields.iter().all(|v| hex(v)));
                let context = recovery::ForwardContext {
                    ledger: &ledger,
                    authority: &auth,
                    old: &old,
                    new: &next,
                    prior_head: &head,
                    next_head: fields[0],
                    old_digest: &prior.digest,
                    new_digest: fields[1],
                };
                let expected = recovery::ForwardExpected {
                    target_authority_sha256: fields[2],
                    ledger_receipt: fields[3],
                    old_receipt: fields[4],
                    new_receipt: fields[5],
                };
                let before = [
                    fs::read(ledger.join(NAME)).unwrap(),
                    fs::read(auth.join("authority.conf")).unwrap(),
                    fs::read(next.join("revocations.krl")).unwrap(),
                ];
                let result = recovery::forward_check(&context, &expected, &key);
                if i < 13 {
                    assert!(result.is_err(), "{phase:?}");
                } else {
                    let r = result.unwrap();
                    assert_eq!(r.status, "successor_aligned");
                    assert_eq!(r.unobstructed(), i >= 18);
                    assert_eq!(r.authority_marker, i < 16);
                    assert_eq!(r.ledger_marker, i < 18);
                }
                assert_eq!(
                    before,
                    [
                        fs::read(ledger.join(NAME)).unwrap(),
                        fs::read(auth.join("authority.conf")).unwrap(),
                        fs::read(next.join("revocations.krl")).unwrap()
                    ]
                );
                assert_eq!(fs::read_to_string(retained).unwrap(), bytes);
            }
            let l = load(&Store::open(&ledger).unwrap()).unwrap();
            let a = authority::load(&Store::open(&auth).unwrap()).unwrap();
            let summary = l.summary().unwrap();
            let ledger_new = i >= 9;
            let auth_new = i >= 13;
            let ledger_locked = i < 18;
            let auth_locked = (1..16).contains(&i);
            assert_eq!(
                summary.version,
                prior.version + u64::from(ledger_new),
                "{phase:?}"
            );
            assert_eq!(summary.count, 1 + usize::from(ledger_new));
            assert_eq!(a.version, prior.version + u64::from(auth_new));
            assert_eq!(a.id, summary.authority);
            assert_eq!(summary.head == head, !ledger_new);
            assert_eq!(ledger.join(LOCK).exists(), ledger_locked);
            assert_eq!(auth.join(".authority-lock").exists(), auth_locked);
            assert_eq!(
                next.join(".trust-successor-pending").exists(),
                (2..6).contains(&i)
            );
            assert_eq!(next.join("anchor.conf").exists(), i >= 3);
            assert_eq!(next.join("revocations.krl").exists(), i >= 4);
            assert_eq!(
                [
                    fs::read(old.join("anchor.conf")).unwrap(),
                    fs::read(old.join("revocations.krl")).unwrap()
                ],
                before_old
            );
            let lr = recovery::inspect(&ledger, Kind::Ledger).unwrap();
            let ar = recovery::inspect(&auth, Kind::Authority).unwrap();
            assert_eq!(lr.stages, usize::from(i == 8));
            assert_eq!(ar.stages, usize::from(i == 12));
            assert_eq!(
                recovery::receipt(&ledger, Kind::Ledger).is_ok(),
                !ledger_locked
            );
            assert_eq!(
                recovery::receipt(&auth, Kind::Authority).is_ok(),
                !auth_locked
            );
            assert_eq!(status(&ledger).is_ok(), !ledger_locked);
            assert_eq!(authority::status(&auth).is_ok(), !auth_locked);
            if ledger_locked {
                assert_eq!(
                    fs::read(ledger.join(LOCK)).unwrap(),
                    b"ledger-operation-v1\n"
                );
            }
            if auth_locked {
                assert_eq!(
                    fs::read(auth.join(".authority-lock")).unwrap(),
                    b"authority-operation-v1\n"
                );
            }
            let diagnosis = recovery::reconcile(&ledger, &auth, &old, &next, &head);
            if (2..6).contains(&i) || i == 8 || i == 12 {
                assert!(diagnosis.is_err(), "{phase:?}");
            } else {
                let r = diagnosis.unwrap();
                let expected = if i < 2 {
                    "prior_aligned"
                } else if !ledger_new {
                    "successor_staged_unrecorded"
                } else if !auth_new {
                    "ledger_ahead"
                } else {
                    "successor_aligned"
                };
                assert_eq!(r.status, expected, "{phase:?}");
                assert!(r.prior_head_matched);
                assert_eq!(r.unobstructed(), !ledger_locked && !auth_locked);
            }
            if i >= 6 {
                let successor = trust::revision(&next, "fixture").unwrap();
                assert_eq!(successor.version, prior.version + 1);
                trust::prove(
                    &old,
                    &next,
                    "fixture",
                    &prior.digest,
                    &successor.digest,
                    &key,
                )
                .unwrap();
                if ledger_new {
                    assert_eq!(l.entries.last().unwrap().snapshot, successor.digest);
                }
                if auth_new {
                    assert_eq!(a.digest, successor.digest);
                }
                let nonce = "a".repeat(64);
                let c = recoveryapprove::Context {
                    ledger: &ledger,
                    authority: &auth,
                    old: &old,
                    new: &next,
                    head: &head,
                    old_digest: &prior.digest,
                    new_digest: &successor.digest,
                    nonce: &nonce,
                };
                assert_eq!(
                    recoveryapprove::prepare(&c, &key, 120).is_ok(),
                    (9..12).contains(&i),
                    "{phase:?}"
                );
                let plan = crate::recovery::ForwardContext {
                    ledger: &ledger,
                    authority: &auth,
                    old: &old,
                    new: &next,
                    prior_head: &head,
                    next_head: &summary.head,
                    old_digest: &prior.digest,
                    new_digest: &successor.digest,
                };
                assert_eq!(
                    crate::recovery::forward_plan(&plan, &key).is_ok(),
                    (9..12).contains(&i),
                    "{phase:?}"
                );
                // A stale transaction must not advance an already published ledger.
                if ledger_new && !ledger_locked {
                    let stale = Revoke {
                        authority: &auth,
                        old: &old,
                        new: &next,
                        head: &head,
                        digest: &prior.digest,
                        key: &key,
                    };
                    assert!(matches!(revoke(&ledger, &stale), Err(Error::Conflict)));
                    assert_eq!(status(&ledger).unwrap().head, summary.head);
                }
            } else if i >= 2 {
                assert!(trust::revision(&next, "fixture").is_err());
                assert!(recovery::receipt(&next, Kind::Trust).is_err());
            }
        }
    }
}
