//! CredentialRadar across servers: which keys appear in several authorized_keys
//! files, and whether they are protected the same way in each. Same output rules
//! as `radar`: file numbers, line numbers and fixed labels only.
use crate::radar::{self, Advisory, Error, Finding};
use std::collections::{BTreeMap, BTreeSet};

pub const FILE_LIMIT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// Position of the file in the input, from 1.
    pub file: usize,
    pub line: usize,
    /// Has a source limit, forced command or `restrict`.
    pub limited: bool,
    pub expires: bool,
    authority: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SharedKey {
    pub algorithm: &'static str,
    pub bits: u32,
    pub hardware_backed: bool,
    pub places: Vec<Place>,
    pub findings: Vec<Finding>,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Comparison {
    pub files: usize,
    pub entries: usize,
    /// Lines that could not be compared. Review those files one at a time.
    pub unusable: usize,
    pub distinct: usize,
    pub shared: Vec<SharedKey>,
}
impl Comparison {
    pub fn status(&self) -> &'static str {
        if self.unusable > 0 || self.shared.iter().any(|k| !k.findings.is_empty()) {
            "review_required"
        } else if self.shared.is_empty() {
            "no_shared_keys"
        } else {
            "shared_keys_found"
        }
    }
}

fn is_header(line: &str) -> bool {
    line.starts_with("==> ") && line.ends_with(" <==")
}

// `tail -n +1 FILE FILE` writes "==> NAME <==" before each file. The names are
// used only as separators and are never kept.
fn split_files(input: &str) -> Result<Vec<Vec<&str>>, Error> {
    let mut files: Vec<Vec<&str>> = Vec::new();
    for line in input.lines() {
        if is_header(line) {
            files.push(Vec::new());
        } else if let Some(file) = files.last_mut() {
            file.push(line);
        } else if !line.trim().is_empty() {
            return Err(Error::FileHeaders);
        }
    }
    if !(2..=FILE_LIMIT).contains(&files.len()) {
        return Err(Error::FileHeaders);
    }
    Ok(files)
}

pub fn compare(input: &str) -> Result<Comparison, Error> {
    // Checks the whole input first: private keys and the total entry limit.
    let headers = input.lines().filter(|l| is_header(l)).count();
    let total = radar::entry_count(input)?.saturating_sub(headers);
    if total > radar::ENTRY_LIMIT {
        return Err(Error::TooManyEntries);
    }
    let files = split_files(input)?;
    let mut parsed = Vec::new();
    for (index, lines) in files.iter().enumerate() {
        for (number, line) in lines.iter().enumerate() {
            let line = line.trim_start_matches(radar::is_blank);
            if !line.is_empty() && !line.starts_with('#') {
                parsed.push((index + 1, radar::parse_line(number + 1, line).ok()));
            }
        }
    }
    let keys: Vec<_> = parsed
        .iter()
        .map(|(_, c)| c.as_ref().map(|c| c.key))
        .collect();
    let decoded = radar::decode(&keys)?;
    let mut unusable = 0;
    let mut order = Vec::new();
    let mut found: BTreeMap<String, SharedKey> = BTreeMap::new();
    for ((file, candidate), decoded) in parsed.iter().zip(decoded) {
        let (Some(c), Some(d)) = (candidate, decoded) else {
            unusable += 1;
            continue;
        };
        let place = Place {
            file: *file,
            line: c.line,
            limited: c.options.limited,
            expires: c.options.expiry.is_some(),
            authority: c.options.certificate_authority,
        };
        found
            .entry(d.fingerprint)
            .or_insert_with_key(|fingerprint| {
                order.push(fingerprint.clone());
                SharedKey {
                    algorithm: c.key.name,
                    bits: d.bits,
                    hardware_backed: c.key.hardware_backed(),
                    places: Vec::new(),
                    findings: Vec::new(),
                    advisories: Vec::new(),
                }
            })
            .places
            .push(place);
    }
    let distinct = found.len();
    let mut shared = Vec::new();
    // Keep the order in which keys first appear in the input.
    for fingerprint in order {
        let Some(mut key) = found.remove(&fingerprint) else {
            continue;
        };
        let files: BTreeSet<_> = key.places.iter().map(|p| p.file).collect();
        if files.len() < 2 {
            continue;
        }
        let differs =
            |test: fn(&Place) -> bool| key.places.iter().any(test) && !key.places.iter().all(test);
        for (test, finding) in [
            (
                (|p| p.limited) as fn(&Place) -> bool,
                Finding::LimitedInSome,
            ),
            (|p| p.expires, Finding::ExpiresInSome),
            (|p| p.authority, Finding::AuthorityInSome),
        ] {
            if differs(test) {
                key.findings.push(finding);
            }
        }
        if !key.places.iter().any(|p| p.limited) {
            key.advisories.push(Advisory::Unrestricted);
        }
        shared.push(key);
    }
    Ok(Comparison {
        files: files.len(),
        entries: parsed.len(),
        unusable,
        distinct,
        shared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn files_are_split_on_tail_headers_only() {
        let files = split_files("\n==> a <==\none\n\n==> b c <==\ntwo\nthree\n").unwrap();
        assert_eq!(files, [vec!["one", ""], vec!["two", "three"]]);
        // An empty file still counts, so later file numbers stay right.
        assert_eq!(split_files("==> a <==\n\n==> b <==\nx").unwrap().len(), 2);
        for bad in [
            "",
            "one\n",
            "==> a <==\none\n",
            "one\n==> a <==\n==> b <==\n",
            "==>a<==\n==>b<==\n",
        ] {
            assert_eq!(split_files(bad), Err(Error::FileHeaders), "{bad}");
        }
        let many = "==> a <==\n".repeat(FILE_LIMIT + 1);
        assert_eq!(split_files(&many), Err(Error::FileHeaders));
    }
    #[test]
    fn whole_input_is_checked_first() {
        let head = "==> a <==\n==> b <==\n";
        assert_eq!(
            compare(&format!("{head}-----BEGIN OPENSSH PRIVATE KEY-----\n")),
            Err(Error::PrivateKey)
        );
        assert_eq!(
            compare(&format!("{head}{}", "x\n".repeat(radar::ENTRY_LIMIT + 1))),
            Err(Error::TooManyEntries)
        );
        let empty = compare(head).unwrap();
        assert_eq!((empty.status(), empty.files), ("no_shared_keys", 2));
    }
}
