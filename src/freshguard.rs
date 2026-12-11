//! Single-use local checkpoint challenges. No production authorization.
use crate::{
    fresh,
    local::{self, Store},
    registry,
};
use std::{
    io::{self, Write},
    path::Path,
};
const NAME: &str = "freshguard.conf";
const LOCK: &str = ".freshguard-lock";
const INACTIVE: &str = "schema=1\ninactive=true\n";
const MAX_TTL: u64 = 120;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Store,
    Busy,
    Context,
    Inactive,
    Expired,
    Rejected,
}
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Store
    }
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_guard_input",
            Self::Store => "guard_indeterminate",
            Self::Busy => "guard_busy_or_interrupted",
            Self::Context => "guard_context_mismatch",
            Self::Inactive => "guard_challenge_not_active",
            Self::Expired => "guard_challenge_expired",
            Self::Rejected => "guard_checkpoint_rejected",
        }
    }
}
pub(crate) fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn number(s: &str) -> Result<u64, Error> {
    let n = s.parse::<u64>().map_err(|_| Error::Store)?;
    if n.to_string() != s {
        return Err(Error::Store);
    }
    Ok(n)
}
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
            .filter(|v| hex(v))
            .ok_or(Error::Store)?;
        let boot = l
            .next()
            .and_then(|v| v.strip_prefix("boot="))
            .filter(|v| registry::boot_valid(v))
            .ok_or(Error::Store)?;
        let start = number(
            l.next()
                .and_then(|v| v.strip_prefix("start="))
                .ok_or(Error::Store)?,
        )?;
        let end = number(
            l.next()
                .and_then(|v| v.strip_prefix("end="))
                .ok_or(Error::Store)?,
        )?;
        let message = l.next().ok_or(Error::Store)?;
        let fields: Vec<_> = message.lines().collect();
        if fields.len() != 8 || fields[0] != fresh::GUARD_NAMESPACE || !message.ends_with('\n') {
            return Err(Error::Store);
        }
        for (i, p) in [
            (1, "authority="),
            (3, "snapshot="),
            (4, "head="),
            (5, "nonce="),
        ] {
            if !fields[i].strip_prefix(p).is_some_and(hex) {
                return Err(Error::Store);
            }
        }
        number(fields[2].strip_prefix("version=").ok_or(Error::Store)?)?;
        let issued = number(fields[6].strip_prefix("issued=").ok_or(Error::Store)?)?;
        let expires = number(fields[7].strip_prefix("expires=").ok_or(Error::Store)?)?;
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
    fn context(&self, head: &str, nonce: &str) -> bool {
        self.message
            .lines()
            .nth(4)
            .and_then(|l| l.strip_prefix("head="))
            == Some(head)
            && self
                .message
                .lines()
                .nth(5)
                .and_then(|l| l.strip_prefix("nonce="))
                == Some(nonce)
    }
    fn live(&self) -> Result<(), Error> {
        let (boot, t) = registry::clock().map_err(|_| Error::Store)?;
        if boot != self.boot || t < self.start || t >= self.end {
            return Err(Error::Expired);
        }
        Ok(())
    }
}
fn load(s: &Store) -> Result<Option<Active>, Error> {
    Active::decode(&s.read(NAME)?)
}
pub(crate) struct StoreFormat {
    pub name: &'static str,
    pub lock: &'static str,
    pub stage: &'static str,
    pub marker: &'static [u8],
}
const FORMAT: StoreFormat = StoreFormat {
    name: NAME,
    lock: LOCK,
    stage: ".freshguard-stage-",
    marker: b"freshguard-operation-v1\n",
};
// Private instrumentation points are used only by the unit-test child.
// Production callers always supply a no-op callback, never a runtime switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Boundary {
    MarkerSynced,
    StageSynced,
    Linked,
    StageRemoved,
    Renamed,
    DirectorySynced,
    Readback,
    LockRemoved,
    UnlockSynced,
}
impl StoreFormat {
    pub(crate) fn publish(&self, s: &Store, text: &str, replace: bool) -> Result<(), Error> {
        self.publish_observed(s, text, replace, |_| {})
    }
    pub(crate) fn publish_observed(
        &self,
        s: &Store,
        text: &str,
        replace: bool,
        mut observe: impl FnMut(Boundary),
    ) -> Result<(), Error> {
        let stage = format!("{}{}", self.stage, local::random_hex()?);
        let mut f = s.create(&stage)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        observe(Boundary::StageSynced);
        if replace {
            s.replace(&stage, self.name)?;
            observe(Boundary::Renamed);
        } else {
            s.link(&stage, self.name)?;
            observe(Boundary::Linked);
            s.remove(&stage)?;
            observe(Boundary::StageRemoved);
        }
        s.sync()?;
        observe(Boundary::DirectorySynced);
        if s.read(self.name)? != text {
            return Err(Error::Store);
        }
        observe(Boundary::Readback);
        Ok(())
    }
    pub(crate) fn locked<T>(
        &self,
        path: &Path,
        op: impl FnOnce(&Store, bool) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.locked_observed(path, op, |_| {})
    }
    pub(crate) fn locked_observed<T>(
        &self,
        path: &Path,
        op: impl FnOnce(&Store, bool) -> Result<T, Error>,
        mut observe: impl FnMut(Boundary),
    ) -> Result<T, Error> {
        let s = Store::open(path)?;
        let mut f = s.create(self.lock).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Error::Busy
            } else {
                Error::Store
            }
        })?;
        f.write_all(self.marker)?;
        f.sync_all()?;
        s.sync()?;
        drop(f);
        observe(Boundary::MarkerSynced);
        let mut exists = false;
        for e in s.entries()? {
            let n = e?.file_name();
            if n == self.name {
                exists = true;
            } else if n != self.lock {
                return Err(Error::Store);
            }
        }
        let r = op(&s, exists);
        if matches!(r, Err(Error::Store)) {
            return r;
        }
        s.remove(self.lock)?;
        observe(Boundary::LockRemoved);
        s.sync()?;
        observe(Boundary::UnlockSynced);
        r
    }
}
pub struct Issue<'a> {
    pub ledger: &'a Path,
    pub authority: &'a Path,
    pub snapshot: &'a Path,
    pub head: &'a str,
    pub pin: &'a str,
    pub ttl: u64,
}
pub fn issue(path: &Path, c: &Issue<'_>) -> Result<String, Error> {
    if !hex(c.head) || !hex(c.pin) || !(1..=MAX_TTL).contains(&c.ttl) {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if exists {
            load(s)?;
        }
        let nonce = local::random_hex()?;
        let (boot, start) = registry::clock().map_err(|_| Error::Store)?;
        let end = start.checked_add(c.ttl * 100).ok_or(Error::Store)?;
        let ctx = fresh::Context {
            ledger: c.ledger,
            authority: c.authority,
            snapshot: c.snapshot,
            head: c.head,
            nonce: &nonce,
        };
        let message = fresh::prepare_guard(&ctx, c.ttl).map_err(|_| Error::Rejected)?;
        let a = Active {
            pin: c.pin.into(),
            boot,
            start,
            end,
            message,
        };
        a.live()?;
        let encoded = a.encode();
        Active::decode(&encoded)?;
        FORMAT.publish(s, &encoded, exists)?;
        a.live()?;
        Ok(a.message)
    })
}
pub fn verify(path: &Path, c: &fresh::Context<'_>, input: &str) -> Result<(), Error> {
    if !hex(c.head) || !hex(c.nonce) || input.len() > 24576 {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if !exists {
            return Err(Error::Inactive);
        }
        let a = load(s)?.ok_or(Error::Inactive)?;
        if !a.context(c.head, c.nonce) {
            return Err(Error::Context);
        }
        // Commit consumption before any signature/context/time verification.
        FORMAT.publish(s, INACTIVE, true)?;
        a.live()?;
        fresh::verify_guard(c, &a.pin, input, &a.message).map_err(|_| Error::Rejected)?;
        a.live()
    })
}
pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok()
}

#[cfg(test)]
pub(crate) mod publication_tests {
    use super::*;
    use crate::{anchorvault, recovery};
    use std::{
        fs,
        os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
        path::PathBuf,
        process::{Command, Stdio},
    };
    const F: StoreFormat = StoreFormat {
        name: "anchorvault.conf",
        lock: ".anchorvault-lock",
        stage: ".anchorvault-stage-",
        marker: b"anchorvault-operation-v1\n",
    };
    fn record(revision: u64) -> String {
        format!(
            "schema=1\ncontext={}\npin={}\nreceipt={}\nrevision={revision}\n",
            "a".repeat(64),
            "b".repeat(64),
            if revision == 0 {
                "c".repeat(64)
            } else {
                "d".repeat(64)
            }
        )
    }
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "gc-pw-publication-{}",
                local::random_hex().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    // This child only exists in the Rust test harness, never the shipping CLI.
    // The parent waits for a checkpoint on stdout, then kills the child.
    #[test]
    #[ignore = "subprocess harness invoked by matrix tests"]
    fn publication_child() {
        let Some(path) = std::env::var_os("GC_PW_TEST_PUBLICATION_ROOT") else {
            return;
        };
        let path = PathBuf::from(path);
        assert_eq!(path.parent(), Some(std::env::temp_dir().as_path()));
        assert!(path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("gc-pw-publication-"))
            .is_some_and(hex));
        let target = std::env::var("GC_PW_TEST_PUBLICATION_PHASE").unwrap();
        let replace = std::env::var("GC_PW_TEST_PUBLICATION_REPLACE").unwrap() == "yes";
        let observe = |p: Boundary| {
            if format!("{p:?}") == target {
                println!("PUBLICATION_BOUNDARY {p:?}");
                std::io::stdout().flush().unwrap();
                // Bounded fallback if the parent fails; never resume publication.
                std::thread::sleep(std::time::Duration::from_secs(30));
                std::process::exit(97);
            }
        };
        F.locked_observed(
            &path,
            |s, exists| {
                assert_eq!(exists, replace);
                F.publish_observed(s, &record(u64::from(replace)), replace, observe)
            },
            observe,
        )
        .unwrap();
        panic!("requested checkpoint not reached");
    }
    pub(crate) fn kill_child_at(mut child: std::process::Child, expected: String) {
        use std::io::{BufRead, BufReader};
        let output = BufReader::new(child.stdout.take().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let seen = output
                .lines()
                .any(|line| line.is_ok_and(|line| line.ends_with(&expected)));
            let _ = tx.send(seen);
        });
        let seen = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or(false);
        let killed = child.kill();
        let status = child.wait().unwrap();
        reader.join().unwrap();
        assert!(seen, "child missed boundary: {status}");
        killed.unwrap();
        assert_eq!(status.signal(), Some(9));
    }
    fn run_case(replace: bool, phase: Boundary) {
        let t = Temp::new();
        if replace {
            F.locked(&t.0, |s, exists| {
                assert!(!exists);
                F.publish(s, &record(0), false)
            })
            .unwrap();
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "freshguard::publication_tests::publication_child",
                "--nocapture",
                "--ignored",
            ])
            .env("GC_PW_TEST_PUBLICATION_ROOT", &t.0)
            .env("GC_PW_TEST_PUBLICATION_PHASE", format!("{phase:?}"))
            .env(
                "GC_PW_TEST_PUBLICATION_REPLACE",
                if replace { "yes" } else { "no" },
            )
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        kill_child_at(child, format!("PUBLICATION_BOUNDARY {phase:?}"));
        let marker = t.0.join(F.lock);
        let unlocked = matches!(phase, Boundary::LockRemoved | Boundary::UnlockSynced);
        assert_eq!(marker.exists(), !unlocked, "marker {phase:?}");
        let report = recovery::inspect(&t.0, recovery::Kind::AnchorVault).unwrap();
        if unlocked {
            assert_eq!(report.status(), "no_observed_obstruction");
            assert_eq!(
                anchorvault::status(&t.0).unwrap().revision,
                u64::from(replace)
            );
            assert!(recovery::receipt(&t.0, recovery::Kind::AnchorVault).is_ok());
        } else {
            assert_ne!(report.status(), "no_observed_obstruction");
            assert!(matches!(anchorvault::status(&t.0), Err(Error::Busy)));
            assert!(recovery::receipt(&t.0, recovery::Kind::AnchorVault).is_err());
            assert_eq!(fs::read(&marker).unwrap(), F.marker);
        }
        let published = t.0.join(F.name);
        let expected_revision = if replace {
            if matches!(phase, Boundary::MarkerSynced | Boundary::StageSynced) {
                0
            } else {
                1
            }
        } else {
            0
        };
        if !replace && matches!(phase, Boundary::MarkerSynced | Boundary::StageSynced) {
            assert!(!published.exists());
        } else {
            assert_eq!(
                fs::read_to_string(published).unwrap(),
                record(expected_revision)
            );
        }
        assert_eq!(
            report.stages,
            usize::from(matches!(phase, Boundary::StageSynced | Boundary::Linked))
        );
        if phase == Boundary::Linked {
            assert_eq!(report.unsafe_entries, 2);
        }
    }
    #[test]
    fn create_publication_process_kill_boundaries() {
        for phase in [
            Boundary::MarkerSynced,
            Boundary::StageSynced,
            Boundary::Linked,
            Boundary::StageRemoved,
            Boundary::DirectorySynced,
            Boundary::Readback,
            Boundary::LockRemoved,
            Boundary::UnlockSynced,
        ] {
            run_case(false, phase);
        }
    }
    #[test]
    fn replace_publication_process_kill_boundaries() {
        for phase in [
            Boundary::MarkerSynced,
            Boundary::StageSynced,
            Boundary::Renamed,
            Boundary::DirectorySynced,
            Boundary::Readback,
            Boundary::LockRemoved,
            Boundary::UnlockSynced,
        ] {
            run_case(true, phase);
        }
    }
}
