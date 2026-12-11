//! Signed forward links between completed recovery journal receipts.
use crate::{fresh, freshguard, recovery, recoveryseal};
use std::path::Path;
pub const NAMESPACE: &str = "goreecloud-passwordless-recoveryanchor-v1";
pub struct Context<'a> {
    pub prior: &'a Path,
    pub current: &'a Path,
    pub receipt: &'a str,
    pub archive: &'a str,
}
fn observation(c: &Context<'_>) -> Result<(String, String), fresh::Error> {
    if !freshguard::hex(c.receipt) || !freshguard::hex(c.archive) {
        return Err(fresh::Error::Input);
    }
    let next = recovery::anchor_successor(c.prior, c.current, c.receipt)
        .map_err(|_| fresh::Error::Context)?;
    Ok((
        format!(
            "{NAMESPACE}\ncontext={}\nprior={}\nnext={next}\n",
            c.archive, c.receipt
        ),
        next,
    ))
}
pub fn prepare(c: &Context<'_>) -> Result<String, fresh::Error> {
    Ok(observation(c)?.0)
}
pub fn verify(c: &Context<'_>, pin: &str, input: &str) -> Result<String, fresh::Error> {
    let (message, next) = observation(c)?;
    recoveryseal::verify_detached(pin, input, 4, NAMESPACE, &message)?;
    if observation(c)? != (message, next.clone()) {
        return Err(fresh::Error::Context);
    }
    Ok(next)
}
