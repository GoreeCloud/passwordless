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
impl StoreFormat {
    pub(crate) fn publish(&self, s: &Store, text: &str, replace: bool) -> Result<(), Error> {
        let stage = format!("{}{}", self.stage, local::random_hex()?);
        let mut f = s.create(&stage)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        if replace {
            s.replace(&stage, self.name)?;
        } else {
            s.link(&stage, self.name)?;
            s.remove(&stage)?;
        }
        s.sync()?;
        if s.read(self.name)? != text {
            return Err(Error::Store);
        }
        Ok(())
    }
    pub(crate) fn locked<T>(
        &self,
        path: &Path,
        op: impl FnOnce(&Store, bool) -> Result<T, Error>,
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
        s.sync()?;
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
