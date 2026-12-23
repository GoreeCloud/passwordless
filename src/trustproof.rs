//! Restricted explicit-key KRL set comparison, never general KRL proof.
//! Supports bare Ed25519 and ECDSA P-256 keys only.
use crate::trust::Error;
use std::collections::BTreeSet;
const MAGIC: &[u8] = b"SSHKRL\n\0";
pub(crate) struct Wire<'a>(pub &'a [u8]);
impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Profile);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Profile)?,
        ))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Profile)?,
        ))
    }
    pub fn string(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn empty(&self) -> bool {
        self.0.is_empty()
    }
}
pub(crate) struct Explicit {
    pub version: u64,
    /// Complete SSH wire keys, so two key types can never be confused.
    pub keys: BTreeSet<Vec<u8>>,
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
            let key = section.string()?;
            supported(key)?;
            if !keys.insert(key.to_vec()) {
                return Err(Error::Profile);
            }
        }
    }
    Ok(Explicit { version, keys })
}
// Exactly one bare key of a supported type, with nothing after it.
fn supported(blob: &[u8]) -> Result<(), Error> {
    let mut key = Wire(blob);
    let valid = match key.string()? {
        b"ssh-ed25519" => key.string()?.len() == 32,
        b"ecdsa-sha2-nistp256" => {
            let curve = key.string()?;
            let point = key.string()?;
            curve == b"nistp256" && point.len() == 65 && point[0] == 4
        }
        _ => false,
    };
    if !valid || !key.empty() {
        return Err(Error::Profile);
    }
    Ok(())
}
/// Decode base64 whose padding OpenSSH or the caller has already checked.
pub(crate) fn unbase64(encoded: &str) -> Option<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut blob = Vec::with_capacity(encoded.len() / 4 * 3);
    let (mut bits, mut held) = (0u32, 0);
    for b in encoded.trim_end_matches('=').bytes() {
        let value = alphabet.iter().position(|v| *v == b)?;
        bits = (bits << 6) | value as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            blob.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    Some(blob)
}
/// Decode one canonical "type base64\n" line to its SSH wire form.
pub(crate) fn wire_key(canonical: &str) -> Result<Vec<u8>, Error> {
    let line = canonical.strip_suffix('\n').ok_or(Error::Profile)?;
    if !crate::credential::canonical_device_key(line) {
        return Err(Error::Profile);
    }
    let (name, encoded) = line.split_once(' ').ok_or(Error::Profile)?;
    let blob = unbase64(encoded).ok_or(Error::Profile)?;
    supported(&blob)?;
    if Wire(&blob).string()? != name.as_bytes() {
        return Err(Error::Profile);
    }
    Ok(blob)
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
    fn wire_keys_are_exact() {
        let text = |parts: &[&[u8]]| {
            let mut v = Vec::new();
            for p in parts {
                v.extend_from_slice(&(p.len() as u32).to_be_bytes());
                v.extend_from_slice(p);
            }
            v
        };
        let point = [&[4u8][..], &[7; 64]].concat();
        let compressed = [&[2u8][..], &[7; 64]].concat();
        let (ed, p256) = (&b"ssh-ed25519"[..], &b"ecdsa-sha2-nistp256"[..]);
        assert!(supported(&text(&[ed, &[7; 32]])).is_ok());
        assert!(supported(&text(&[p256, b"nistp256", &point])).is_ok());
        for bad in [
            text(&[ed, &[7; 31]]),
            text(&[ed, &[7; 32], b""]),
            text(&[p256, b"nistp384", &point]),
            text(&[p256, b"nistp256", &compressed]),
            text(&[p256, b"nistp256", &point[..64]]),
            text(&[p256, b"nistp256", &point, b""]),
            text(&[b"ecdsa-sha2-nistp384", b"nistp384", &point]),
            text(&[b"ssh-rsa", b"x", b"y"]),
            Vec::new(),
        ] {
            assert!(supported(&bad).is_err());
        }
        // 32 zero bytes, and the P-256 base point.
        let ed = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}\n", "A".repeat(43));
        assert_eq!(wire_key(&ed).unwrap()[19..], [0; 32]);
        let g = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=\n";
        let blob = wire_key(g).unwrap();
        assert_eq!((blob.len(), blob[39], blob[103]), (104, 4, 0xf5));
        assert!(wire_key(g.trim_end()).is_err());
        assert!(wire_key(&g.replace("fU=", "fV=")).is_err());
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
