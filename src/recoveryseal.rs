//! Detached, pinned-key seals over exact completed recovery journal receipts.
//! Does not make a journal authoritative or authorize any repair.
use crate::{fresh, freshguard, proof, recovery, trust};
use std::path::Path;
pub const NAMESPACE: &str = "goreecloud-passwordless-recoveryseal-v1";
fn message(context: &str, receipt: &str) -> String {
    format!("{NAMESPACE}\ncontext={context}\nreceipt={receipt}\n")
}
pub fn prepare(path: &Path, context: &str) -> Result<String, fresh::Error> {
    if !freshguard::hex(context) {
        return Err(fresh::Error::Input);
    }
    let receipt = recovery::seal_receipt(path).map_err(|_| fresh::Error::Context)?;
    Ok(message(context, &receipt))
}
pub fn verify(path: &Path, context: &str, pin: &str, input: &str) -> Result<(), fresh::Error> {
    let expected = prepare(path, context)?;
    verify_detached(pin, input, 3, NAMESPACE, &expected)?;
    if prepare(path, context)? != expected {
        return Err(fresh::Error::Context);
    }
    Ok(())
}
pub(crate) fn verify_detached(
    pin: &str,
    input: &str,
    count: usize,
    namespace: &'static str,
    expected: &str,
) -> Result<(), fresh::Error> {
    use fresh::Error;
    if !freshguard::hex(pin) || input.len() > 24576 {
        return Err(Error::Input);
    }
    let (key, rest) = input.split_once('\n').ok_or(Error::Input)?;
    let key = trust::ca_key(key).map_err(|_| Error::Input)?;
    if fresh::key_id(&key)? != pin {
        return Err(Error::Context);
    }
    let mut fields = rest.splitn(count + 1, '\n');
    let supplied = (0..count)
        .map(|_| fields.next().ok_or(Error::Input))
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let sig = fields.next().ok_or(Error::Input)?;
    if supplied != expected {
        return Err(Error::Context);
    }
    proof::verify_message(&key, &supplied, sig, namespace).map_err(|_| Error::Signature)?;
    Ok(())
}
