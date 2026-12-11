//! Signed evidence of a narrowly scoped recovery review; never executes repair.
use crate::{fresh, proof, recovery, trust};
use std::path::Path;
pub const NAMESPACE: &str = "goreecloud-passwordless-recoveryapprove-v1";
pub(crate) const TOKEN_NAMESPACE: &str = "goreecloud-passwordless-recoverytoken-v1";
const MAX_TTL: u64 = 120;
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub ledger: &'a Path,
    pub authority: &'a Path,
    pub old: &'a Path,
    pub new: &'a Path,
    pub head: &'a str,
    pub old_digest: &'a str,
    pub new_digest: &'a str,
    pub nonce: &'a str,
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Context<'_> {
    fn evidence(&self, key: &str, reviewer: Option<&str>) -> Result<String, fresh::Error> {
        if ![self.head, self.old_digest, self.new_digest, self.nonce]
            .iter()
            .all(|s| hex(s))
        {
            return Err(fresh::Error::Input);
        }
        recovery::approval_evidence(
            self.ledger,
            self.authority,
            self.old,
            self.new,
            self.head,
            &recovery::ApprovalEvidence {
                old_digest: self.old_digest,
                new_digest: self.new_digest,
                key,
                reviewer,
                plan: false,
            },
        )
        .map_err(|_| fresh::Error::Context)
    }
    fn message(&self, evidence: &str, issued: u64, expires: u64, namespace: &str) -> String {
        format!("{namespace}\naction=review_forward_activation\nevidence={evidence}\nnonce={}\nissued={issued}\nexpires={expires}\n",self.nonce)
    }
}
pub fn prepare(c: &Context<'_>, key: &str, ttl: u64) -> Result<String, fresh::Error> {
    prepare_inner(c, key, ttl, NAMESPACE)
}
pub(crate) fn prepare_token(c: &Context<'_>, key: &str, ttl: u64) -> Result<String, fresh::Error> {
    prepare_inner(c, key, ttl, TOKEN_NAMESPACE)
}
fn prepare_inner(
    c: &Context<'_>,
    key: &str,
    ttl: u64,
    namespace: &str,
) -> Result<String, fresh::Error> {
    if !(1..=MAX_TTL).contains(&ttl) {
        return Err(fresh::Error::Input);
    }
    let evidence = c.evidence(key, None)?;
    let issued = fresh::now()?;
    let expires = issued.checked_add(ttl).ok_or(fresh::Error::Time)?;
    Ok(c.message(&evidence, issued, expires, namespace))
}
pub fn verify(c: &Context<'_>, pin: &str, input: &str) -> Result<(), fresh::Error> {
    verify_inner(c, pin, input, NAMESPACE, None)
}
pub(crate) fn verify_token(
    c: &Context<'_>,
    pin: &str,
    input: &str,
    exact: &str,
) -> Result<(), fresh::Error> {
    verify_inner(c, pin, input, TOKEN_NAMESPACE, Some(exact))
}
fn verify_inner(
    c: &Context<'_>,
    pin: &str,
    input: &str,
    namespace: &'static str,
    exact: Option<&str>,
) -> Result<(), fresh::Error> {
    use fresh::Error;
    if !hex(pin) || input.len() > 24576 {
        return Err(Error::Input);
    }
    let (key, rest) = input.split_once('\n').ok_or(Error::Input)?;
    let (approver, rest) = rest.split_once('\n').ok_or(Error::Input)?;
    let approver = trust::ca_key(approver).map_err(|_| Error::Input)?;
    if fresh::key_id(&approver)? != pin {
        return Err(Error::Context);
    }
    let mut lines = rest.splitn(7, '\n');
    let fields: Vec<_> = lines.by_ref().take(6).collect();
    if fields.len() != 6 {
        return Err(Error::Input);
    }
    let sig = lines.next().ok_or(Error::Input)?;
    let issued = fresh::number(fields[4].strip_prefix("issued=").ok_or(Error::Input)?)?;
    let expires = fresh::number(fields[5].strip_prefix("expires=").ok_or(Error::Input)?)?;
    if !expires
        .checked_sub(issued)
        .is_some_and(|v| (1..=MAX_TTL).contains(&v))
    {
        return Err(Error::Time);
    }
    let start = fresh::now()?;
    fresh::time_window(issued, expires, start)?;
    let e = c.evidence(key, Some(&approver))?;
    let supplied = fields.join("\n") + "\n";
    if supplied != c.message(&e, issued, expires, namespace) || exact.is_some_and(|m| m != supplied)
    {
        return Err(Error::Context);
    }
    proof::verify_message(&approver, &supplied, sig, namespace).map_err(|_| Error::Signature)?;
    if c.evidence(key, Some(&approver))? != e {
        return Err(Error::Context);
    }
    let end = fresh::now()?;
    if end < start {
        return Err(Error::Time);
    }
    fresh::time_window(issued, expires, end)?;
    Ok(())
}
