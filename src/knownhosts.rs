//! CredentialRadar for known_hosts: which servers a client already trusts.
//! Same output rules as `radar`: line numbers and fixed labels only, never host
//! names, addresses, key material or comments.
use crate::radar::{self, Advisory, Entry, Error, Finding, KeyText, Report};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    None,
    Authority,
    Revoked,
}

struct Line<'a> {
    number: usize,
    marker: Marker,
    hosts: &'a str,
    key: KeyText<'a>,
}

fn split(text: &str) -> (&str, &str) {
    match text.split_once(radar::is_blank) {
        Some((first, rest)) => (first, rest.trim_start_matches(radar::is_blank)),
        None => (text, ""),
    }
}

// "|1|<base64 of 20 bytes>|<base64 of 20 bytes>", exactly one per line.
fn hashed_host(text: &str) -> bool {
    let part = |s: &str| {
        s.len() == 28
            && s.ends_with('=')
            && s[..27]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    };
    text.strip_prefix("|1|")
        .and_then(|rest| rest.split_once('|'))
        .is_some_and(|(salt, hash)| part(salt) && part(hash))
}

fn parse_line(number: usize, line: &str) -> Result<Line<'_>, Entry> {
    let bad = |finding| Err(Entry::unusable(number, "unrecognized", finding));
    let (marker, rest) = if line.starts_with('@') {
        let (marker, rest) = split(line);
        match marker {
            "@cert-authority" => (Marker::Authority, rest),
            "@revoked" => (Marker::Revoked, rest),
            _ => return bad(Finding::Malformed),
        }
    } else {
        (Marker::None, line)
    };
    let (hosts, key) = split(rest);
    // Only one marker is allowed, and a hashed name must stand alone.
    if hosts.is_empty() || hosts.starts_with('@') {
        return bad(Finding::Malformed);
    }
    if hosts.starts_with('|') && !hashed_host(hosts) {
        return bad(Finding::Malformed);
    }
    match radar::parse_key(key) {
        Ok(key) => Ok(Line {
            number,
            marker,
            hosts,
            key,
        }),
        Err((algorithm, finding)) => Err(Entry::unusable(number, algorithm, finding)),
    }
}

// A pattern made only of wildcards, such as "*", trusts the key for any host.
fn matches_every_host(hosts: &str) -> bool {
    hosts
        .split(',')
        .any(|p| p.contains('*') && p.bytes().all(|b| matches!(b, b'*' | b'?')))
}

// Names that can be compared between lines: not hashed, negated or wildcards.
fn plain_names(hosts: &str) -> impl Iterator<Item = String> + '_ {
    hosts
        .split(',')
        .filter(|h| !h.is_empty() && !h.starts_with(['|', '!']) && !h.contains(['*', '?']))
        .map(str::to_lowercase)
}

pub fn review(input: &str) -> Result<Report, Error> {
    let parsed: Vec<_> = radar::entry_lines(input)?
        .into_iter()
        .map(|(number, line)| parse_line(number, line))
        .collect();
    let keys: Vec<_> = parsed
        .iter()
        .map(|p| p.as_ref().ok().map(|l| l.key))
        .collect();
    let decoded = radar::decode(&keys)?;

    let mut revoked = BTreeSet::new();
    let mut uses: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_name: BTreeMap<(String, &str), BTreeSet<&str>> = BTreeMap::new();
    for (line, observed) in parsed.iter().zip(&decoded) {
        let (Ok(line), Some(observed)) = (line, observed) else {
            continue;
        };
        let fingerprint = observed.fingerprint.as_str();
        if line.marker == Marker::Revoked {
            revoked.insert(fingerprint);
            continue;
        }
        *uses.entry(fingerprint).or_default() += 1;
        // Several authorities for one name are normal; several keys are not.
        if line.marker == Marker::None {
            for name in plain_names(line.hosts) {
                by_name
                    .entry((name, line.key.name))
                    .or_default()
                    .insert(fingerprint);
            }
        }
    }

    let entries = parsed
        .iter()
        .zip(&decoded)
        .map(|(line, observed)| {
            let line = match line {
                Ok(line) => line,
                Err(entry) => return entry.clone(),
            };
            let Some(observed) = observed else {
                return Entry::unusable(line.number, line.key.name, Finding::RejectedByOpenssh);
            };
            let mut findings = Vec::new();
            let mut advisories = Vec::new();
            if line.marker == Marker::Revoked {
                // Revoking a weak or widely matched key is the right outcome.
                advisories.push(Advisory::MarkedRevoked);
            } else {
                let fingerprint = observed.fingerprint.as_str();
                line.key
                    .strength(observed.bits, &mut findings, &mut advisories);
                if line.marker == Marker::Authority {
                    findings.push(Finding::CertificateAuthority);
                }
                if matches_every_host(line.hosts) {
                    findings.push(Finding::EveryHost);
                }
                if revoked.contains(fingerprint) {
                    findings.push(Finding::AlsoRevoked);
                }
                if line.marker == Marker::None
                    && plain_names(line.hosts).any(|name| by_name[&(name, line.key.name)].len() > 1)
                {
                    findings.push(Finding::ConflictingKey);
                }
                if uses[fingerprint] > 1 {
                    advisories.push(Advisory::SharedKey);
                }
            }
            if !line.hosts.starts_with('|') {
                advisories.push(Advisory::HostsVisible);
            }
            Entry {
                line: line.number,
                algorithm: line.key.name,
                bits: Some(observed.bits),
                hardware_backed: line.key.hardware_backed(),
                findings,
                advisories,
            }
        })
        .collect();
    Ok(Report { entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "ssh-ed25519 AAAA";

    #[test]
    fn hashed_names_are_strict() {
        let part = format!("{}=", "A".repeat(27));
        assert!(hashed_host(&format!("|1|{part}|{part}")));
        for bad in [
            format!("|2|{part}|{part}"),
            format!("|1|{part}"),
            format!("|1|{part}|{part}|"),
            format!("|1|{part}|{part},other"),
            format!("|1|{}|{part}", "A".repeat(28)),
            format!("|1|{part}|{}", "\u{e9}".repeat(14)),
            "|".into(),
        ] {
            assert!(!hashed_host(&bad), "{bad}");
        }
    }
    #[test]
    fn markers_and_fields() {
        let text = format!("@cert-authority \t *.a,b \t {KEY} note");
        let line = parse_line(3, &text).ok().unwrap();
        assert_eq!(
            (line.number, line.marker, line.hosts, line.key.blob),
            (3, Marker::Authority, "*.a,b", "AAAA")
        );
        for bad in [
            format!("@CERT-AUTHORITY a {KEY}"),
            format!("@revoked @cert-authority a {KEY}"),
            format!("@other a {KEY}"),
            format!("@ a {KEY}"),
            format!("|1|bad a {KEY}"),
            "@revoked".into(),
            "host".into(),
            KEY.into(),
        ] {
            let entry = parse_line(1, &bad).err().unwrap();
            assert_eq!(entry.findings, [Finding::Malformed], "{bad}");
        }
    }
    #[test]
    fn host_patterns() {
        for (hosts, every) in [
            ("*", true),
            ("a,**", true),
            ("*?", true),
            ("!a,*", true),
            ("?", false),
            ("*.a", false),
            ("[*]:22", false),
            ("", false),
        ] {
            assert_eq!(matches_every_host(hosts), every, "{hosts}");
        }
        let names: Vec<_> = plain_names("A.b,!c,*.d,e?,,[F]:22").collect();
        assert_eq!(names, ["a.b", "[f]:22"]);
        assert_eq!(plain_names("|1|x|y").count(), 0);
    }
    // Deterministic mutation sweep: parsing must never panic on any framing.
    #[test]
    fn mutated_lines_never_panic() {
        let seed = b"@cert-authority *.a,[b]:22,|1|AAAA=|BBBB= ssh-ed25519 AAAAC3Nz= note";
        let alphabet = b"|@,=* \t!?[]:Aa-\xc3\xa9";
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..50_000 {
            let mut line = seed.to_vec();
            for _ in 0..4 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let at = (state >> 8) as usize % line.len();
                let with = alphabet[(state >> 40) as usize % alphabet.len()];
                match state % 3 {
                    0 => line[at] = with,
                    1 => line.insert(at, with),
                    _ => {
                        line.remove(at);
                    }
                }
            }
            if let Ok(line) = parse_line(1, &String::from_utf8_lossy(&line)) {
                matches_every_host(line.hosts);
                plain_names(line.hosts).count();
            }
        }
    }
}
