//! Single-use recovery review evidence, not a repair execution token.
use crate::{
    fresh,
    freshguard::{self, Error, StoreFormat},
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
    if fresh::key_id(key).map_err(|_| Error::Input)? == pin {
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
pub fn verify(path: &Path, c: &recoveryapprove::Context<'_>, input: &str) -> Result<(), Error> {
    if !freshguard::hex(c.nonce) || input.len() > 24576 {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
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
        j.save(s, true)?;
        let result = (|| {
            a.live()?;
            recoveryapprove::verify_token(c, &a.pin, input, &a.message)
                .map_err(|_| Error::Rejected)?;
            a.live()
        })();
        let outcome = match result {
            Ok(()) => "verified",
            Err(Error::Expired) => "expired",
            Err(Error::Store) => return result,
            Err(_) => "rejected",
        };
        j.entries.last_mut().ok_or(Error::Store)?.outcome = outcome.into();
        j.save(s, true)?;
        result
    })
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
        let encoded = self.encode();
        Self::decode(&encoded)?;
        FORMAT.publish(s, &encoded, replace)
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
