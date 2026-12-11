//! Owner-local current archive receipt; not a secret vault or recovery authority.
use crate::{
    freshguard::{self, Error, StoreFormat},
    local::Store,
    recovery, recoveryanchor, recoveryseal,
};
use std::path::Path;
const FORMAT: StoreFormat = StoreFormat {
    name: "anchorvault.conf",
    lock: ".anchorvault-lock",
    stage: ".anchorvault-stage-",
    marker: b"anchorvault-operation-v1\n",
};
#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub context: String,
    pub pin: String,
    pub receipt: String,
    pub revision: u64,
}
impl State {
    fn encode(&self) -> String {
        format!(
            "schema=1\ncontext={}\npin={}\nreceipt={}\nrevision={}\n",
            self.context, self.pin, self.receipt, self.revision
        )
    }
    fn decode(s: &str) -> Result<Self, Error> {
        let mut lines = s.lines();
        if lines.next() != Some("schema=1") {
            return Err(Error::Store);
        }
        let mut hex_field = |prefix: &str| {
            lines
                .next()
                .and_then(|v| v.strip_prefix(prefix))
                .filter(|v| freshguard::hex(v))
                .map(str::to_owned)
                .ok_or(Error::Store)
        };
        let context = hex_field("context=")?;
        let pin = hex_field("pin=")?;
        let receipt = hex_field("receipt=")?;
        let revision = freshguard::number(
            lines
                .next()
                .and_then(|v| v.strip_prefix("revision="))
                .ok_or(Error::Store)?,
        )?;
        let r = Self {
            context,
            pin,
            receipt,
            revision,
        };
        if r.encode() != s {
            return Err(Error::Store);
        }
        Ok(r)
    }
}
fn load(s: &Store) -> Result<State, Error> {
    State::decode(&s.read(FORMAT.name)?)
}
fn distinct(s: &Store, path: &Path) -> Result<(), Error> {
    let other = Store::open(path)?;
    if s.identity()? == other.identity()? {
        return Err(Error::Context);
    }
    Ok(())
}
pub fn init(
    path: &Path,
    journal: &Path,
    context: &str,
    pin: &str,
    expected: &str,
    input: &str,
) -> Result<State, Error> {
    if ![context, pin, expected].iter().all(|v| freshguard::hex(v)) {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if exists {
            load(s)?;
            return Err(Error::Context);
        }
        distinct(s, journal)?;
        let message = recoveryseal::prepare(journal, context).map_err(|_| Error::Rejected)?;
        if message
            != format!(
                "{}\ncontext={context}\nreceipt={expected}\n",
                recoveryseal::NAMESPACE
            )
        {
            return Err(Error::Context);
        }
        recoveryseal::verify_detached(pin, input, 3, recoveryseal::NAMESPACE, &message)
            .map_err(|_| Error::Rejected)?;
        if recoveryseal::prepare(journal, context).map_err(|_| Error::Rejected)? != message {
            return Err(Error::Context);
        }
        let r = State {
            context: context.into(),
            pin: pin.into(),
            receipt: expected.into(),
            revision: 0,
        };
        FORMAT.publish(s, &r.encode(), false)?;
        Ok(r)
    })
}
pub fn status(path: &Path) -> Result<State, Error> {
    FORMAT.locked(path, |s, exists| {
        if exists {
            load(s)
        } else {
            Err(Error::Inactive)
        }
    })
}
pub fn advance(
    path: &Path,
    prior: &Path,
    current: &Path,
    expected: &str,
    input: &str,
) -> Result<State, Error> {
    if !freshguard::hex(expected) {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if !exists {
            return Err(Error::Inactive);
        }
        let mut r = load(s)?;
        if r.receipt != expected {
            return Err(Error::Context);
        }
        distinct(s, prior)?;
        distinct(s, current)?;
        let revision = r.revision.checked_add(1).ok_or(Error::Rejected)?;
        let c = recoveryanchor::Context {
            prior,
            current,
            receipt: &r.receipt,
            archive: &r.context,
        };
        let next = recoveryanchor::verify(&c, &r.pin, input).map_err(|_| Error::Rejected)?;
        r.receipt = next;
        r.revision = revision;
        FORMAT.publish(s, &r.encode(), true)?;
        Ok(r)
    })
}
pub fn check(path: &Path, journal: &Path, expected: &str) -> Result<State, Error> {
    if !freshguard::hex(expected) {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if !exists {
            return Err(Error::Inactive);
        }
        let r = load(s)?;
        distinct(s, journal)?;
        if r.receipt != expected
            || recovery::seal_receipt(journal).map_err(|_| Error::Rejected)? != r.receipt
        {
            return Err(Error::Context);
        }
        Ok(r)
    })
}
pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok()
}
