//! Restricted explicit-Ed25519 KRL set comparison, never general KRL proof.
use crate::trust::Error;
use std::collections::BTreeSet;
const MAGIC: &[u8] = b"SSHKRL\n\0";
struct Wire<'a>(&'a [u8]);
impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Profile);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Profile)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Profile)?,
        ))
    }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}
pub(crate) struct Explicit {
    pub version: u64,
    pub keys: BTreeSet<[u8; 32]>,
}
pub(crate) fn parse(bytes: &[u8]) -> Result<Explicit, Error> {
    if bytes.len() > 65536 {
        return Err(Error::Profile);
    }
    let mut w = Wire(bytes);
    if w.take(8)? != MAGIC || w.u32()? != 1 {
        return Err(Error::Profile);
    }
    let version = w.u64()?;
    w.u64()?; // generated_date is metadata, not freshness
    if w.u64()? != 0 || !w.string()?.is_empty() {
        return Err(Error::Profile);
    }
    w.string()?; // bounded comment is semantically irrelevant
    let mut keys = BTreeSet::new();
    while !w.empty() {
        if w.take(1)? != [2] {
            return Err(Error::Profile);
        }
        let mut section = Wire(w.string()?);
        if section.empty() {
            return Err(Error::Profile);
        }
        while !section.empty() {
            let mut key = Wire(section.string()?);
            if key.string()? != b"ssh-ed25519" {
                return Err(Error::Profile);
            }
            let raw: [u8; 32] = key.string()?.try_into().map_err(|_| Error::Profile)?;
            if !key.empty() || !keys.insert(raw) {
                return Err(Error::Profile);
            }
        }
    }
    Ok(Explicit { version, keys })
}
pub(crate) fn nominated(raw: &[u8; 32], canonical: &str) -> Result<bool, Error> {
    let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    blob.extend_from_slice(raw);
    let encoded = crate::trust::run(crate::trust::command("/usr/bin/base64"), &blob)?;
    Ok(format!("ssh-ed25519 {encoded}") == canonical)
}
// A canonical bare Ed25519 key is a fixed 51-byte SSH wire blob;
// its base64 encoding is exactly 68 unpadded characters.
pub(crate) fn raw_key(canonical: &str) -> Result<[u8; 32], Error> {
    let encoded = canonical
        .strip_prefix("ssh-ed25519 ")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(Error::Profile)?;
    if encoded.len() != 68 {
        return Err(Error::Profile);
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut blob = Vec::with_capacity(51);
    for chunk in encoded.as_bytes().chunks_exact(4) {
        let mut n = 0u32;
        for b in chunk {
            n = (n << 6) | alphabet.iter().position(|v| v == b).ok_or(Error::Profile)? as u32;
        }
        blob.extend_from_slice(&n.to_be_bytes()[1..]);
    }
    let mut wire = Wire(&blob);
    if wire.string()? != b"ssh-ed25519" {
        return Err(Error::Profile);
    }
    let raw = wire.string()?.try_into().map_err(|_| Error::Profile)?;
    if !wire.empty() {
        return Err(Error::Profile);
    }
    Ok(raw)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn empty() -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        v.extend_from_slice(&1u32.to_be_bytes());
        v.extend_from_slice(&[0; 32]);
        v
    }
    #[test]
    fn truncated_and_unsupported_wire_refused() {
        let v = empty();
        assert!(parse(&v).is_ok());
        for i in 0..v.len() {
            assert!(parse(&v[..i]).is_err());
        }
        for tag in [1, 3, 4, 5, 255] {
            let mut x = v.clone();
            x.extend_from_slice(&[tag, 0, 0, 0, 0]);
            assert!(parse(&x).is_err());
        }
        let mut x = v.clone();
        x[35] = 1;
        assert!(parse(&x).is_err());
        let mut x = v;
        x.extend_from_slice(&[2, 255, 255, 255, 255]);
        assert!(parse(&x).is_err());
    }
}
