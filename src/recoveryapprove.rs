//! Signed evidence of a narrowly scoped recovery review; never executes repair.
use crate::{fresh, proof, recovery, trust};
use std::path::Path;
pub const NAMESPACE: &str = "goreecloud-passwordless-recoveryapprove-v1";
const MAX_TTL: u64 = 120;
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
    fn evidence(&self, key: &str) -> Result<String, fresh::Error> {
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
            },
        )
        .map_err(|_| fresh::Error::Context)
    }
    fn message(&self, evidence: &str, issued: u64, expires: u64) -> String {
        format!("{NAMESPACE}\naction=review_forward_activation\nevidence={evidence}\nnonce={}\nissued={issued}\nexpires={expires}\n",self.nonce)
    }
}
pub fn prepare(c: &Context<'_>, key: &str, ttl: u64) -> Result<String, fresh::Error> {
    if !(1..=MAX_TTL).contains(&ttl) {
        return Err(fresh::Error::Input);
    }
    let evidence = c.evidence(key)?;
    let issued = fresh::now()?;
    let expires = issued.checked_add(ttl).ok_or(fresh::Error::Time)?;
    Ok(c.message(&evidence, issued, expires))
}
pub fn verify(c: &Context<'_>, pin: &str, input: &str) -> Result<(), fresh::Error> {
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
    let e = c.evidence(key)?;
    let supplied = fields.join("\n") + "\n";
    if supplied != c.message(&e, issued, expires) {
        return Err(Error::Context);
    }
    proof::verify_message(&approver, &supplied, sig, NAMESPACE).map_err(|_| Error::Signature)?;
    if c.evidence(key)? != e {
        return Err(Error::Context);
    }
    let end = fresh::now()?;
    if end < start {
        return Err(Error::Time);
    }
    fresh::time_window(issued, expires, end)?;
    Ok(())
}
