//! Bounded read-only recovery inspection. No repair or authority decisions.
use crate::{authority, freshguard, ledger, local::Store, policy, policyvault, registry, trust};
use std::{io, os::unix::fs::MetadataExt, path::Path};
const LIMIT: usize = 128;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Policy,
    Registry,
    Authority,
    Trust,
    Ledger,
    FreshGuard,
}
impl Kind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "policy" => Some(Self::Policy),
            "registry" => Some(Self::Registry),
            "authority" => Some(Self::Authority),
            "trust" => Some(Self::Trust),
            "ledger" => Some(Self::Ledger),
            "freshguard" => Some(Self::FreshGuard),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Registry => "registry",
            Self::Authority => "authority",
            Self::Trust => "trust",
            Self::Ledger => "ledger",
            Self::FreshGuard => "freshguard",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Published,
    Marker,
    Stage,
    Unknown,
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn pref(s: &str, p: &str) -> bool {
    s.strip_prefix(p).is_some_and(hex)
}
fn classify(k: Kind, n: &str) -> Class {
    use Class::*;
    match k {
        Kind::FreshGuard => match n {
            "freshguard.conf" => Published,
            ".freshguard-lock" => Marker,
            _ if pref(n, ".freshguard-stage-") => Stage,
            _ => Unknown,
        },
        Kind::Ledger => match n {
            "trust-ledger.conf" => Published,
            ".ledger-lock" => Marker,
            _ if pref(n, ".ledger-stage-") => Stage,
            _ => Unknown,
        },
        Kind::Policy => match n {
            "policy.conf" | "policy-vault.conf" => Published,
            ".policy-lock" | ".policy-save-pending" | ".policy-vault-pending" => Marker,
            _ if pref(n, ".policy-stage-") || pref(n, ".policy-vault-stage-") => Stage,
            _ => Unknown,
        },
        Kind::Registry => match n {
            ".registry-lock" => Marker,
            _ if pref(n, ".registry-stage-") => Stage,
            _ if n
                .strip_prefix("device-")
                .and_then(|v| v.strip_suffix(".record"))
                .is_some_and(hex) =>
            {
                Published
            }
            _ => Unknown,
        },
        Kind::Authority => match n {
            "authority.conf" => Published,
            ".authority-lock" => Marker,
            _ if pref(n, ".authority-stage-") => Stage,
            _ => Unknown,
        },
        Kind::Trust => match n {
            "anchor.conf" | "revocations.krl" => Published,
            ".trust-successor-pending" => Marker,
            _ if pref(n, ".trust-stage-") => Stage,
            _ => Unknown,
        },
    }
}
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: std::ffi::OsString,
    class: Class,
    safe: bool,
    stamp: [i128; 10],
}
fn scan(s: &Store, k: Kind) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    for entry in s.entries()? {
        if out.len() == LIMIT {
            return Err(io::Error::other("recovery inventory limit"));
        }
        let name = entry?.file_name();
        let m = s.entry_metadata(&name)?;
        let class = name.to_str().map_or(Class::Unknown, |n| classify(k, n));
        let safe = m.is_file()
            && m.uid() == s.uid_for_inspection()
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= 65536;
        out.push(Entry {
            name,
            class,
            safe,
            stamp: [
                m.dev().into(),
                m.ino().into(),
                m.mode().into(),
                m.uid().into(),
                m.nlink().into(),
                m.len().into(),
                m.mtime().into(),
                m.mtime_nsec().into(),
                m.ctime().into(),
                m.ctime_nsec().into(),
            ],
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}
#[derive(Debug, Default)]
pub struct Report {
    pub published: usize,
    pub markers: usize,
    pub stages: usize,
    pub unknown: usize,
    pub unsafe_entries: usize,
    pub valid: usize,
    pub invalid: usize,
    pub complete: bool,
    pub changed: bool,
}
impl Report {
    pub fn status(&self) -> &'static str {
        if self.changed {
            "inventory_changed"
        } else if self.unsafe_entries > 0 || self.unknown > 0 || self.invalid > 0 {
            "unsafe_or_invalid"
        } else if self.markers > 0 || self.stages > 0 {
            "operation_present_or_interrupted"
        } else if !self.complete {
            "incomplete_store"
        } else {
            "no_observed_obstruction"
        }
    }
}
pub fn inspect(path: &Path, kind: Kind) -> io::Result<Report> {
    let s = Store::open(path)?;
    inspect_store(&s, kind)
}
fn inspect_store(s: &Store, kind: Kind) -> io::Result<Report> {
    let before = scan(s, kind)?;
    let mut r = Report::default();
    for e in &before {
        match e.class {
            Class::Published => r.published += 1,
            Class::Marker => r.markers += 1,
            Class::Stage => r.stages += 1,
            Class::Unknown => r.unknown += 1,
        }
        if !e.safe {
            r.unsafe_entries += 1;
        }
    }
    // Only recognized published files are parsed. Never read unknown files,
    // lock contents, or staging artifacts. Do not follow symlinks.
    for e in before
        .iter()
        .filter(|e| e.class == Class::Published && e.safe)
    {
        let n = e
            .name
            .to_str()
            .ok_or_else(|| io::Error::other("invalid name"))?;
        let valid = match kind {
            Kind::Policy if n == "policy.conf" => {
                s.read(n).ok().is_some_and(|v| policy::validate(&v).is_ok())
            }
            Kind::Policy => policyvault::read(s).is_ok(),
            Kind::Registry => registry::diagnostic_record(s, n),
            Kind::Authority => authority::diagnostic_record(s),
            Kind::Trust => trust::diagnostic_record(s, n),
            Kind::Ledger => ledger::diagnostic_record(s),
            Kind::FreshGuard => freshguard::diagnostic_record(s),
        };
        if valid {
            r.valid += 1;
        } else {
            r.invalid += 1;
        }
    }
    r.complete = match kind {
        Kind::Policy | Kind::Authority | Kind::Ledger | Kind::FreshGuard => r.published == 1,
        Kind::Registry => r.published <= 32,
        Kind::Trust => r.published == 2,
    };
    r.changed = scan(s, kind)? != before;
    Ok(r)
}

fn digest(s: &Store, kind: Kind, entries: &[Entry]) -> io::Result<String> {
    let mut frame = b"goreecloud-passwordless-recovery-receipt-v1\0".to_vec();
    frame.extend_from_slice(kind.label().as_bytes());
    frame.push(0);
    for e in entries {
        if e.class != Class::Published || !e.safe {
            return Err(io::Error::other("obstructed store"));
        }
        let name = e
            .name
            .to_str()
            .ok_or_else(|| io::Error::other("invalid name"))?;
        let bytes = s.read_bytes(name, 65536)?;
        frame.extend_from_slice(&(name.len() as u64).to_be_bytes());
        frame.extend_from_slice(name.as_bytes());
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        frame.extend_from_slice(&bytes);
    }
    let result = trust::run(trust::command("/usr/bin/sha256sum"), &frame)
        .map_err(|_| io::Error::other("receipt unavailable"))?;
    let digest = result
        .strip_suffix("  -\n")
        .filter(|v| hex(v))
        .ok_or_else(|| io::Error::other("invalid digest"))?;
    Ok(digest.into())
}
// Receipt covers exact published names/bytes, not paths or filesystem timestamps.
// Refuse evidence if the observed store changes or fails existing validation.
pub fn receipt(path: &Path, kind: Kind) -> io::Result<String> {
    let s = Store::open(path)?;
    let before = scan(&s, kind)?;
    if inspect_store(&s, kind)?.status() != "no_observed_obstruction" || scan(&s, kind)? != before {
        return Err(io::Error::other("obstructed store"));
    }
    let first = digest(&s, kind, &before)?;
    if scan(&s, kind)? != before {
        return Err(io::Error::other("changed store"));
    }
    let second = digest(&s, kind, &before)?;
    if first != second || scan(&s, kind)? != before {
        return Err(io::Error::other("changed store"));
    }
    Ok(first)
}
pub fn compare(path: &Path, kind: Kind, expected: &str) -> io::Result<bool> {
    if !hex(expected) {
        return Err(io::Error::other("invalid receipt"));
    }
    Ok(receipt(path, kind)? == expected)
}
