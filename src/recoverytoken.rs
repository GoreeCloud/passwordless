//! Single-use recovery review evidence, not a repair execution token.
use crate::{
    fresh,
    freshguard::{self, Boundary, Error, StoreFormat},
    local::{self, Store},
    recoveryapprove, registry,
};
use std::path::Path;
const FORMAT: StoreFormat = StoreFormat {
    name: "recoverytoken.conf",
    lock: ".recoverytoken-lock",
    stage: ".recoverytoken-stage-",
    marker: b"recoverytoken-operation-v1\n",
};
const INACTIVE: &str = "schema=1\ninactive=true\n";
const MAX_TTL: u64 = 120;
#[derive(Debug, PartialEq, Eq)]
struct Active {
    pin: String,
    boot: String,
    start: u64,
    end: u64,
    message: String,
}
impl Active {
    fn encode(&self) -> String {
        format!(
            "schema=1\npin={}\nboot={}\nstart={}\nend={}\n{}",
            self.pin, self.boot, self.start, self.end, self.message
        )
    }
    fn decode(s: &str) -> Result<Option<Self>, Error> {
        if s == INACTIVE {
            return Ok(None);
        }
        let mut l = s.splitn(6, '\n');
        if l.next() != Some("schema=1") {
            return Err(Error::Store);
        }
        let pin = l
            .next()
            .and_then(|v| v.strip_prefix("pin="))
            .filter(|v| freshguard::hex(v))
            .ok_or(Error::Store)?;
        let boot = l
            .next()
            .and_then(|v| v.strip_prefix("boot="))
            .filter(|v| registry::boot_valid(v))
            .ok_or(Error::Store)?;
        let start = freshguard::number(
            l.next()
                .and_then(|v| v.strip_prefix("start="))
                .ok_or(Error::Store)?,
        )?;
        let end = freshguard::number(
            l.next()
                .and_then(|v| v.strip_prefix("end="))
                .ok_or(Error::Store)?,
        )?;
        let message = l.next().ok_or(Error::Store)?;
        let fields: Vec<_> = message.lines().collect();
        if fields.len() != 6
            || fields[0] != recoveryapprove::TOKEN_NAMESPACE
            || fields[1] != "action=review_forward_activation"
        {
            return Err(Error::Store);
        }
        for (i, p) in [(2, "evidence="), (3, "nonce=")] {
            if !fields[i].strip_prefix(p).is_some_and(freshguard::hex) {
                return Err(Error::Store);
            }
        }
        let issued = freshguard::number(fields[4].strip_prefix("issued=").ok_or(Error::Store)?)?;
        let expires = freshguard::number(fields[5].strip_prefix("expires=").ok_or(Error::Store)?)?;
        let ttl = expires
            .checked_sub(issued)
            .filter(|v| (1..=MAX_TTL).contains(v))
            .ok_or(Error::Store)?;
        if end.checked_sub(start) != Some(ttl * 100) || fields.join("\n") + "\n" != message {
            return Err(Error::Store);
        }
        let a = Self {
            pin: pin.into(),
            boot: boot.into(),
            start,
            end,
            message: message.into(),
        };
        if a.encode() != s {
            return Err(Error::Store);
        }
        Ok(Some(a))
    }
    fn live(&self) -> Result<(), Error> {
        let (boot, t) = registry::clock().map_err(|_| Error::Store)?;
        if boot != self.boot || t < self.start || t >= self.end {
            return Err(Error::Expired);
        }
        Ok(())
    }
    fn nonce(&self) -> Option<&str> {
        self.message.lines().nth(3)?.strip_prefix("nonce=")
    }
}
fn load(s: &Store) -> Result<Journal, Error> {
    Journal::decode(&s.read(FORMAT.name)?)
}
pub fn issue(
    path: &Path,
    c: &recoveryapprove::Context<'_>,
    key: &str,
    pin: &str,
    ttl: u64,
) -> Result<String, Error> {
    if !freshguard::hex(pin) || !(1..=MAX_TTL).contains(&ttl) {
        return Err(Error::Input);
    }
    // The signer must not be the nominated revoked key.
    if fresh::subject_id(key).map_err(|_| Error::Input)? == pin {
        return Err(Error::Rejected);
    }
    FORMAT.locked(path, |s, exists| {
        let mut j = if exists { load(s)? } else { Journal::empty() };
        if j.pending() {
            return Err(Error::Store);
        }
        if j.entries.len() == LIMIT {
            return Err(Error::Rejected);
        }
        let nonce = local::random_hex()?;
        let ctx = recoveryapprove::Context {
            nonce: &nonce,
            ..*c
        };
        let (boot, start) = registry::clock().map_err(|_| Error::Store)?;
        let end = start.checked_add(ttl * 100).ok_or(Error::Store)?;
        let message =
            recoveryapprove::prepare_token(&ctx, key, ttl).map_err(|_| Error::Rejected)?;
        let a = Active {
            pin: pin.into(),
            boot,
            start,
            end,
            message,
        };
        a.live()?;
        let entry = Entry::active(&a)?;
        if j.entries.iter().any(|e| e.nonce == entry.nonce) {
            return Err(Error::Store);
        }
        if j.active.is_some() {
            j.entries.last_mut().ok_or(Error::Store)?.outcome = "superseded".into();
        }
        let message = a.message.clone();
        j.entries.push(entry);
        j.active = Some(a);
        j.save(s, exists)?;
        j.active.as_ref().ok_or(Error::Store)?.live()?;
        Ok(message)
    })
}
// Observation callbacks are internal; normal verification has no fault switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyBoundary {
    Lock(Boundary),
    Pending(Boundary),
    BeforeVerification,
    AfterVerification,
    Outcome(Boundary),
}
pub fn verify(path: &Path, c: &recoveryapprove::Context<'_>, input: &str) -> Result<(), Error> {
    verify_observed(path, c, input, |_| {})
}
fn verify_observed(
    path: &Path,
    c: &recoveryapprove::Context<'_>,
    input: &str,
    observe: impl Fn(VerifyBoundary),
) -> Result<(), Error> {
    if !freshguard::hex(c.nonce) || input.len() > 24576 {
        return Err(Error::Input);
    }
    FORMAT.locked_observed(
        path,
        |s, exists| {
            if !exists {
                return Err(Error::Inactive);
            }
            let mut j = load(s)?;
            if j.pending() {
                return Err(Error::Store);
            }
            let a = j.active.take().ok_or(Error::Inactive)?;
            if a.nonce() != Some(c.nonce) {
                return Err(Error::Context);
            }
            j.entries.last_mut().ok_or(Error::Store)?.outcome = "consumed_pending".into();
            j.save_observed(s, true, |b| observe(VerifyBoundary::Pending(b)))?;
            observe(VerifyBoundary::BeforeVerification);
            let result = (|| {
                a.live()?;
                recoveryapprove::verify_token(c, &a.pin, input, &a.message)
                    .map_err(|_| Error::Rejected)?;
                a.live()
            })();
            observe(VerifyBoundary::AfterVerification);
            let outcome = match result {
                Ok(()) => "verified",
                Err(Error::Expired) => "expired",
                Err(Error::Store) => return result,
                Err(_) => "rejected",
            };
            j.entries.last_mut().ok_or(Error::Store)?.outcome = outcome.into();
            j.save_observed(s, true, |b| observe(VerifyBoundary::Outcome(b)))?;
            result
        },
        |b| observe(VerifyBoundary::Lock(b)),
    )
}
pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok_and(|j| !j.pending())
}

// Each entry is a single challenge lifecycle. State and history share one
// atomic publication, so no separate audit store can fall behind consumption.
const JOURNAL_HEADER: &str = "recovery-journal=1\n";
const LIMIT: usize = 64;
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    nonce: String,
    evidence: String,
    pin: String,
    outcome: String,
}
impl Entry {
    fn active(a: &Active) -> Result<Self, Error> {
        Ok(Self {
            nonce: a.nonce().ok_or(Error::Store)?.into(),
            evidence: a
                .message
                .lines()
                .nth(2)
                .and_then(|s| s.strip_prefix("evidence="))
                .ok_or(Error::Store)?
                .into(),
            pin: a.pin.clone(),
            outcome: "active".into(),
        })
    }
    fn line(&self) -> String {
        format!(
            "entry={} {} {} {}\n",
            self.nonce, self.evidence, self.pin, self.outcome
        )
    }
}
struct Journal {
    entries: Vec<Entry>,
    active: Option<Active>,
}
impl Journal {
    fn empty() -> Self {
        Self {
            entries: Vec::new(),
            active: None,
        }
    }
    fn encode(&self) -> String {
        let mut out = JOURNAL_HEADER.to_owned();
        for e in &self.entries {
            out.push_str(&e.line());
        }
        out.push_str("state\n");
        out.push_str(
            &self
                .active
                .as_ref()
                .map_or_else(|| INACTIVE.into(), Active::encode),
        );
        out
    }
    fn decode(s: &str) -> Result<Self, Error> {
        // Legacy stores are accepted; no nonexistent historical events are inferred.
        if !s.starts_with(JOURNAL_HEADER) {
            let active = Active::decode(s)?;
            let entries = active
                .as_ref()
                .map(Entry::active)
                .transpose()?
                .into_iter()
                .collect();
            return Ok(Self { entries, active });
        }
        let (history, state) = s
            .strip_prefix(JOURNAL_HEADER)
            .ok_or(Error::Store)?
            .split_once("state\n")
            .ok_or(Error::Store)?;
        let active = Active::decode(state)?;
        let mut entries: Vec<Entry> = Vec::new();
        for line in history.lines() {
            let f: Vec<_> = line
                .strip_prefix("entry=")
                .ok_or(Error::Store)?
                .split(' ')
                .collect();
            if f.len() != 4
                || !f[..3].iter().all(|v| freshguard::hex(v))
                || !matches!(
                    f[3],
                    "active"
                        | "superseded"
                        | "consumed_pending"
                        | "verified"
                        | "rejected"
                        | "expired"
                )
                || entries.len() == LIMIT
                || entries.iter().any(|e| e.nonce == f[0])
                || entries
                    .last()
                    .is_some_and(|e| matches!(e.outcome.as_str(), "active" | "consumed_pending"))
            {
                return Err(Error::Store);
            }
            entries.push(Entry {
                nonce: f[0].into(),
                evidence: f[1].into(),
                pin: f[2].into(),
                outcome: f[3].into(),
            });
        }
        if let Some(a) = &active {
            if entries.last() != Some(&Entry::active(a)?) {
                return Err(Error::Store);
            }
        } else if entries
            .last()
            .is_some_and(|e| matches!(e.outcome.as_str(), "active" | "superseded"))
        {
            // Supersession is atomic with issuance of a successor.
            return Err(Error::Store);
        }
        let j = Self { entries, active };
        if j.encode() != s {
            return Err(Error::Store);
        }
        Ok(j)
    }
    fn pending(&self) -> bool {
        self.entries
            .last()
            .is_some_and(|e| e.outcome == "consumed_pending")
    }
    fn save(&self, s: &Store, replace: bool) -> Result<(), Error> {
        self.save_observed(s, replace, |_| {})
    }
    fn save_observed(
        &self,
        s: &Store,
        replace: bool,
        observe: impl FnMut(Boundary),
    ) -> Result<(), Error> {
        let encoded = self.encode();
        Self::decode(&encoded)?;
        FORMAT.publish_observed(s, &encoded, replace, observe)
    }
}
// Compatibility of two observed histories, never an authorization decision.
// Seal only complete, nonempty, inactive canonical journals.
pub(crate) fn sealable(s: &str) -> Result<bool, Error> {
    let j = Journal::decode(s)?;
    Ok(
        s.starts_with(JOURNAL_HEADER)
            && !j.entries.is_empty()
            && !j.pending()
            && j.active.is_none(),
    )
}
pub(crate) fn compatible_progression(prior: &str, current: &str) -> Result<bool, Error> {
    let a = Journal::decode(prior)?;
    let b = Journal::decode(current)?;
    if a.pending() || b.pending() || a.entries.is_empty() {
        return Err(Error::Store);
    }
    if b.entries.len() < a.entries.len() {
        return Ok(false);
    }
    for (old, new) in a.entries.iter().zip(&b.entries) {
        if old.nonce != new.nonce || old.evidence != new.evidence || old.pin != new.pin {
            return Ok(false);
        }
        if old.outcome != "active" {
            if old.outcome != new.outcome {
                return Ok(false);
            }
        } else if new.outcome == "active" && a.active != b.active {
            return Ok(false);
        }
    }
    Ok(true)
}

pub struct Summary {
    pub entries: usize,
    pub verified: usize,
    pub rejected: usize,
    pub expired: usize,
    pub superseded: usize,
    pub latest: &'static str,
}
pub fn status(path: &Path) -> Result<Summary, Error> {
    FORMAT.locked(path, |s, exists| {
        if !exists {
            return Err(Error::Inactive);
        }
        let j = load(s)?;
        let count = |v: &str| j.entries.iter().filter(|e| e.outcome == v).count();
        let latest = match j.entries.last().map(|e| e.outcome.as_str()) {
            Some("active") => "active",
            Some("consumed_pending") => "consumed_pending",
            Some("verified") => "verified",
            Some("rejected") => "rejected",
            Some("expired") => "expired",
            Some("superseded") => "superseded",
            _ => "no_recorded_history",
        };
        Ok(Summary {
            entries: j.entries.len(),
            verified: count("verified"),
            rejected: count("rejected"),
            expired: count("expired"),
            superseded: count("superseded"),
            latest,
        })
    })
}

#[cfg(test)]
mod journal_shape_tests {
    use super::*;

    #[test]
    fn superseded_entry_requires_successor() {
        let entry = |nonce: &str, outcome: &str| Entry {
            nonce: nonce.repeat(64),
            evidence: "b".repeat(64),
            pin: "c".repeat(64),
            outcome: outcome.into(),
        };
        let mut journal = Journal {
            entries: vec![entry("a", "superseded")],
            active: None,
        };
        assert!(Journal::decode(&journal.encode()).is_err());
        journal.entries.push(entry("d", "rejected"));
        assert!(Journal::decode(&journal.encode()).is_ok());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::{authority, freshguard::publication_tests::kill_child_at, ledger, recovery, trust};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
        process::{Command, Stdio},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "gc-pw-token-crash-{}",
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
    const ED25519: &[&str] = &["-t", "ed25519"];
    const P256: &[&str] = &["-t", "ecdsa", "-b", "256"];
    fn key(root: &Path, n: &str, kind: &[&str]) -> PathBuf {
        let p = root.join(n);
        assert!(Command::new("/usr/bin/ssh-keygen")
            .args(kind)
            .args(["-q", "-N", "", "-f"])
            .arg(&p)
            .status()
            .unwrap()
            .success());
        p
    }
    struct Fixture {
        root: Temp,
        head: String,
        od: String,
        nd: String,
        key: String,
        pin: String,
        signer: PathBuf,
    }
    impl Fixture {
        fn new(revoked_type: &[&str]) -> Self {
            let root = Temp::new();
            let old = root.dir("old");
            let new = root.dir("new");
            let auth = root.dir("auth");
            let ledger = root.dir("ledger");
            let ca = key(&root.0, "ca", ED25519);
            let revoked = key(&root.0, "revoked", revoked_type);
            let signer = key(&root.0, "reviewer", ED25519);
            let krl = root.0.join("empty.krl");
            assert!(Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-k", "-f"])
                .arg(&krl)
                .arg("/dev/null")
                .status()
                .unwrap()
                .success());
            trust::anchor(
                &old,
                "fixture",
                &fs::read_to_string(ca.with_extension("pub")).unwrap(),
            )
            .unwrap();
            trust::import_krl(&old, &fs::read(krl).unwrap()).unwrap();
            let od = trust::revision(&old, "fixture").unwrap().digest;
            authority::init(&auth, &old, "fixture", &od).unwrap();
            let head = ledger::init(&ledger, &auth, &old).unwrap().head;
            let prior = fs::read(auth.join("authority.conf")).unwrap();
            let key = fs::read_to_string(revoked.with_extension("pub")).unwrap();
            ledger::revoke(
                &ledger,
                &ledger::Revoke {
                    authority: &auth,
                    old: &old,
                    new: &new,
                    head: &head,
                    digest: &od,
                    key: &key,
                },
            )
            .unwrap();
            let nd = trust::revision(&new, "fixture").unwrap().digest;
            // Reconstruct ledger-ahead evidence in this disposable fixture only.
            fs::write(auth.join("authority.conf"), prior).unwrap();
            for p in [auth.join(".authority-lock"), ledger.join(".ledger-lock")] {
                fs::write(&p, b"fixture interrupted").unwrap();
                fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let pin =
                fresh::key_id(&fs::read_to_string(signer.with_extension("pub")).unwrap()).unwrap();
            Self {
                root,
                head,
                od,
                nd,
                key,
                pin,
                signer,
            }
        }
        fn payload(&self, m: &str) -> String {
            let mut p = Command::new("/usr/bin/ssh-keygen")
                .args(["-Y", "sign", "-f"])
                .arg(&self.signer)
                .args(["-n", recoveryapprove::TOKEN_NAMESPACE])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            p.stdin.take().unwrap().write_all(m.as_bytes()).unwrap();
            let out = p.wait_with_output().unwrap();
            assert!(out.status.success());
            format!(
                "{}{}{m}{}",
                self.key,
                fs::read_to_string(self.signer.with_extension("pub")).unwrap(),
                String::from_utf8(out.stdout).unwrap()
            )
        }
    }
    fn context<'a>(
        paths: &'a [PathBuf; 4],
        head: &'a str,
        od: &'a str,
        nd: &'a str,
        nonce: &'a str,
    ) -> recoveryapprove::Context<'a> {
        recoveryapprove::Context {
            ledger: &paths[0],
            authority: &paths[1],
            old: &paths[2],
            new: &paths[3],
            head,
            old_digest: od,
            new_digest: nd,
            nonce,
        }
    }
    fn paths(root: &Path) -> [PathBuf; 4] {
        ["ledger", "auth", "old", "new"].map(|n| root.join(n))
    }
    fn evidence(root: &Path) -> Vec<Vec<u8>> {
        [
            "ledger/trust-ledger.conf",
            "ledger/.ledger-lock",
            "auth/authority.conf",
            "auth/.authority-lock",
            "old/anchor.conf",
            "old/revocations.krl",
            "new/anchor.conf",
            "new/revocations.krl",
        ]
        .iter()
        .map(|n| fs::read(root.join(n)).unwrap())
        .collect()
    }
    #[test]
    #[ignore = "subprocess harness invoked by lifecycle matrices"]
    fn token_child() {
        let Some(root) = std::env::var_os("GC_PW_TEST_TOKEN_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
        assert!(root
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("gc-pw-token-crash-"))
            .is_some_and(freshguard::hex));
        let fields = fs::read_to_string(root.join("context")).unwrap();
        let f: Vec<_> = fields.lines().collect();
        assert_eq!(f.len(), 5);
        assert!(f[..4].iter().all(|v| freshguard::hex(v)));
        assert!(f[4].bytes().all(|b| b.is_ascii_digit()) && !f[4].is_empty());
        let paths = paths(&root);
        let c = context(&paths, f[0], f[1], f[2], f[3]);
        let input = fs::read_to_string(root.join("payload")).unwrap();
        let phase = std::env::var("GC_PW_TEST_TOKEN_PHASE").unwrap();
        let _ = verify_observed(&root.join(format!("token-{}", f[4])), &c, &input, |b| {
            if format!("{b:?}") == phase {
                println!("TOKEN_BOUNDARY {b:?}");
                std::io::stdout().flush().unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
                std::process::exit(97);
            }
        });
        panic!("requested token boundary not reached");
    }
    fn matrix(valid: bool, revoked_type: &[&str]) {
        use VerifyBoundary::*;
        let f = Fixture::new(revoked_type);
        let root = &f.root.0;
        let paths = paths(root);
        let before = evidence(root);
        let phases = [
            Lock(Boundary::MarkerSynced),
            Pending(Boundary::StageSynced),
            Pending(Boundary::Renamed),
            Pending(Boundary::DirectorySynced),
            Pending(Boundary::Readback),
            BeforeVerification,
            AfterVerification,
            Outcome(Boundary::StageSynced),
            Outcome(Boundary::Renamed),
            Outcome(Boundary::DirectorySynced),
            Outcome(Boundary::Readback),
            Lock(Boundary::LockRemoved),
            Lock(Boundary::UnlockSynced),
        ];
        for (i, phase) in phases.into_iter().enumerate() {
            let token = f.root.dir(&format!("token-{i}"));
            let c = context(&paths, &f.head, &f.od, &f.nd, "");
            let m = issue(&token, &c, &f.key, &f.pin, 120).unwrap();
            let nonce = m.lines().nth(3).unwrap().strip_prefix("nonce=").unwrap();
            let c = context(&paths, &f.head, &f.od, &f.nd, nonce);
            let good = f.payload(&m);
            let payload = if valid { good.as_str() } else { "invalid" };
            // Establish the expected result without consuming this test challenge.
            if valid {
                recoveryapprove::verify_token(&c, &f.pin, &good, &m).unwrap();
            }
            fs::write(root.join("payload"), payload).unwrap();
            fs::write(
                root.join("context"),
                format!("{}\n{}\n{}\n{nonce}\n{i}\n", f.head, f.od, f.nd),
            )
            .unwrap();
            let original = fs::read_to_string(token.join(FORMAT.name)).unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "recoverytoken::lifecycle_tests::token_child",
                    "--nocapture",
                    "--ignored",
                ])
                .env("GC_PW_TEST_TOKEN_ROOT", root)
                .env("GC_PW_TEST_TOKEN_PHASE", format!("{phase:?}"))
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            kill_child_at(child, format!("TOKEN_BOUNDARY {phase:?}"));
            let bytes = fs::read_to_string(token.join(FORMAT.name)).unwrap();
            let journal = Journal::decode(&bytes).unwrap();
            let latest = &journal.entries.last().unwrap().outcome;
            let unlocked = matches!(phase, Lock(Boundary::LockRemoved | Boundary::UnlockSynced));
            let active = matches!(
                phase,
                Lock(Boundary::MarkerSynced) | Pending(Boundary::StageSynced)
            );
            let terminal = matches!(
                phase,
                Outcome(Boundary::Renamed | Boundary::DirectorySynced | Boundary::Readback)
            ) || unlocked;
            let expected = if active {
                "active"
            } else if terminal {
                if valid {
                    "verified"
                } else {
                    "rejected"
                }
            } else {
                "consumed_pending"
            };
            assert_eq!(latest, expected, "{phase:?}");
            assert_eq!(journal.entries.len(), 1);
            assert_eq!(journal.active.is_some(), active);
            let original_j = Journal::decode(&original).unwrap();
            let entry = &journal.entries[0];
            let old = &original_j.entries[0];
            assert_eq!(
                (&entry.nonce, &entry.evidence, &entry.pin),
                (&old.nonce, &old.evidence, &old.pin)
            );
            assert_eq!(token.join(FORMAT.lock).exists(), !unlocked);
            let report = recovery::inspect(&token, recovery::Kind::RecoveryToken).unwrap();
            assert_eq!(
                report.stages,
                usize::from(matches!(
                    phase,
                    Pending(Boundary::StageSynced) | Outcome(Boundary::StageSynced)
                ))
            );
            if unlocked {
                assert_eq!(status(&token).unwrap().latest, expected);
                assert!(recovery::receipt(&token, recovery::Kind::RecoveryToken).is_ok());
                assert_eq!(verify(&token, &c, &good), Err(Error::Inactive));
            } else {
                assert_ne!(report.status(), "no_observed_obstruction");
                assert_eq!(verify(&token, &c, &good), Err(Error::Busy));
                assert_eq!(issue(&token, &c, &f.key, &f.pin, 120), Err(Error::Busy));
                assert!(recovery::receipt(&token, recovery::Kind::RecoveryToken).is_err());
                assert_eq!(fs::read(token.join(FORMAT.lock)).unwrap(), FORMAT.marker);
            }
            assert_eq!(fs::read_to_string(token.join(FORMAT.name)).unwrap(), bytes);
            assert_eq!(evidence(root), before);
        }
    }
    #[test]
    fn verified_review_process_kill_matrix() {
        matrix(true, ED25519);
    }
    #[test]
    fn verified_p256_review_process_kill_matrix() {
        matrix(true, P256);
    }
    #[test]
    fn rejected_review_process_kill_matrix() {
        matrix(false, ED25519);
    }
    #[test]
    fn rejected_p256_review_process_kill_matrix() {
        matrix(false, P256);
    }
}
