//! Signed, time-bounded checkpoint evidence. No remote authorization.
use crate::{authority, ledger, proof, trust};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
pub const NAMESPACE: &str = "goreecloud-passwordless-trustfresh-v1";
pub(crate) const GUARD_NAMESPACE: &str = "goreecloud-passwordless-freshguard-v1";
const MAX_TTL: u64 = 300;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Input,
    Context,
    Time,
    Signature,
    Unavailable,
}
impl Error {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Input => "invalid_freshness_input",
            Self::Context => "checkpoint_context_rejected",
            Self::Time => "checkpoint_time_rejected",
            Self::Signature => "checkpoint_signature_rejected",
            Self::Unavailable => "checkpoint_verifier_unavailable",
        }
    }
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Time)?
        .as_secs())
}
pub(crate) fn number(s: &str) -> Result<u64, Error> {
    let n = s.parse::<u64>().map_err(|_| Error::Input)?;
    if n.to_string() != s {
        return Err(Error::Input);
    }
    Ok(n)
}
pub(crate) fn time_window(issued: u64, expires: u64, t: u64) -> Result<(), Error> {
    if !expires
        .checked_sub(issued)
        .is_some_and(|v| (1..=MAX_TTL).contains(&v))
        || t < issued
        || t >= expires
    {
        return Err(Error::Time);
    }
    Ok(())
}
fn pin(key: &str) -> Result<String, Error> {
    let out = trust::run(trust::command("/usr/bin/sha256sum"), key.as_bytes())
        .map_err(|_| Error::Unavailable)?;
    out.strip_suffix("  -\n")
        .filter(|s| hex(s))
        .map(str::to_owned)
        .ok_or(Error::Unavailable)
}
pub fn key_id(input: &str) -> Result<String, Error> {
    let key = trust::ca_key(input).map_err(|_| Error::Input)?;
    pin(&key)
}
/// The same identifier for a revoked subject key, which may also be P-256.
pub(crate) fn subject_id(input: &str) -> Result<String, Error> {
    let key = trust::subject_key(input).map_err(|_| Error::Input)?;
    pin(&key)
}
pub struct Context<'a> {
    pub ledger: &'a Path,
    pub authority: &'a Path,
    pub snapshot: &'a Path,
    pub head: &'a str,
    pub nonce: &'a str,
}
impl Context<'_> {
    fn observe<T>(
        &self,
        op: impl FnOnce(&authority::State, &ledger::Summary) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !hex(self.head) || !hex(self.nonce) {
            return Err(Error::Input);
        }
        ledger::observe_current(self.ledger, self.authority, self.snapshot, self.head, op)
            .map_err(|_| Error::Context)?
    }
}
fn message(
    a: &authority::State,
    l: &ledger::Summary,
    nonce: &str,
    issued: u64,
    expires: u64,
    namespace: &str,
) -> String {
    format!("{namespace}\nauthority={}\nversion={}\nsnapshot={}\nhead={}\nnonce={nonce}\nissued={issued}\nexpires={expires}\n",a.id,a.version,a.digest,l.head)
}
pub fn prepare(c: &Context<'_>, ttl: u64) -> Result<String, Error> {
    prepare_inner(c, ttl, NAMESPACE)
}
pub(crate) fn prepare_guard(c: &Context<'_>, ttl: u64) -> Result<String, Error> {
    prepare_inner(c, ttl, GUARD_NAMESPACE)
}
fn prepare_inner(c: &Context<'_>, ttl: u64, namespace: &str) -> Result<String, Error> {
    if !(1..=MAX_TTL).contains(&ttl) {
        return Err(Error::Input);
    }
    c.observe(|a, l| {
        let issued = now()?;
        let expires = issued.checked_add(ttl).ok_or(Error::Time)?;
        Ok(message(a, l, c.nonce, issued, expires, namespace))
    })
}
pub fn verify(c: &Context<'_>, expected_pin: &str, input: &str) -> Result<(), Error> {
    verify_inner(c, expected_pin, input, NAMESPACE, None)
}
pub(crate) fn verify_guard(
    c: &Context<'_>,
    expected_pin: &str,
    input: &str,
    message: &str,
) -> Result<(), Error> {
    verify_inner(c, expected_pin, input, GUARD_NAMESPACE, Some(message))
}
fn verify_inner(
    c: &Context<'_>,
    expected_pin: &str,
    input: &str,
    namespace: &'static str,
    exact: Option<&str>,
) -> Result<(), Error> {
    if !hex(expected_pin) || input.len() > 24576 {
        return Err(Error::Input);
    }
    let (key, rest) = input.split_once('\n').ok_or(Error::Input)?;
    let key = trust::ca_key(key).map_err(|_| Error::Input)?;
    if pin(&key)? != expected_pin {
        return Err(Error::Context);
    }
    let mut lines = rest.splitn(9, '\n');
    let mut fields = Vec::new();
    for _ in 0..8 {
        fields.push(lines.next().ok_or(Error::Input)?);
    }
    let signature = lines.next().ok_or(Error::Input)?;
    let issued = number(fields[6].strip_prefix("issued=").ok_or(Error::Input)?)?;
    let expires = number(fields[7].strip_prefix("expires=").ok_or(Error::Input)?)?;
    let supplied = fields.join("\n") + "\n";
    c.observe(|a, l| {
        if supplied != message(a, l, c.nonce, issued, expires, namespace)
            || exact.is_some_and(|m| m != supplied)
        {
            return Err(Error::Context);
        }
        let start = now()?;
        time_window(issued, expires, start)?;
        proof::verify_message(&key, &supplied, signature, namespace)
            .map_err(|_| Error::Signature)?;
        let end = now()?;
        if end < start {
            return Err(Error::Time);
        }
        time_window(issued, expires, end)?;
        Ok(())
    })
}
