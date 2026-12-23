//! CredentialRadar for SSH certificates: how long each one works and for whom.
//! OpenSSH checks the encoding and the signature. The fields are then read from
//! the signed data itself, because `ssh-keygen -L` prints key IDs and names
//! unescaped, so a crafted certificate could forge lines in that text.
//! Same output rules as `radar`: line numbers and fixed labels only.
use crate::{
    credential,
    radar::{self, Advisory, Entry, Error, Finding, KeyText, Report},
    trustproof::{unbase64, Wire},
};

pub const LONG_LIFETIME_SECONDS: u64 = 30 * 86_400;

type Pair<'a> = (&'a [u8], &'a [u8]);

struct Certificate<'a> {
    host: bool,
    names: Vec<&'a [u8]>,
    after: u64,
    before: u64,
    critical: Vec<Pair<'a>>,
    extensions: Vec<Pair<'a>>,
    weak_authority: bool,
    sha1_signature: bool,
}

fn strings(data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut wire = Wire(data);
    let mut out = Vec::new();
    while !wire.empty() {
        out.push(wire.string().ok()?);
    }
    Some(out)
}

fn pairs(data: &[u8]) -> Option<Vec<Pair<'_>>> {
    let parts = strings(data)?;
    if parts.len() % 2 != 0 {
        return None;
    }
    Some(parts.chunks_exact(2).map(|p| (p[0], p[1])).collect())
}

fn integer_bits(number: &[u8]) -> usize {
    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    number.get(start).map_or(0, |first| {
        (number.len() - start) * 8 - first.leading_zeros() as usize
    })
}

fn weak_authority(key: &[u8]) -> Option<bool> {
    let mut wire = Wire(key);
    Some(match wire.string().ok()? {
        b"ssh-rsa" => {
            wire.string().ok()?; // public exponent
            integer_bits(wire.string().ok()?) < 2048
        }
        b"ssh-dss" => true,
        _ => false,
    })
}

// Layout from OpenSSH's PROTOCOL.certkeys. Nothing may follow the signature.
fn parse<'a>(name: &str, blob: &'a [u8]) -> Option<Certificate<'a>> {
    let mut wire = Wire(blob);
    if wire.string().ok()? != name.as_bytes() {
        return None;
    }
    let key_fields = match name.split_once("-cert-v01@")?.0 {
        "ssh-ed25519" => 1,
        "sk-ecdsa-sha2-nistp256" => 3,
        _ => 2,
    };
    for _ in 0..=key_fields {
        wire.string().ok()?; // nonce, then the subject's public key
    }
    wire.u64().ok()?; // serial number
    let host = match wire.u32().ok()? {
        1 => false,
        2 => true,
        _ => return None,
    };
    wire.string().ok()?; // key ID
    let names = strings(wire.string().ok()?)?;
    let (after, before) = (wire.u64().ok()?, wire.u64().ok()?);
    let critical = pairs(wire.string().ok()?)?;
    let extensions = pairs(wire.string().ok()?)?;
    wire.string().ok()?; // reserved
    let weak_authority = weak_authority(wire.string().ok()?)?;
    let sha1_signature = Wire(wire.string().ok()?).string().ok()? == b"ssh-rsa";
    wire.empty().then_some(Certificate {
        host,
        names,
        after,
        before,
        critical,
        extensions,
        weak_authority,
        sha1_signature,
    })
}

// An option's data is itself one string, or empty for a flag.
fn option_text(data: &[u8]) -> Option<&[u8]> {
    match strings(data)?.as_slice() {
        [text] => Some(text),
        _ => None,
    }
}

// sshd refuses a certificate with a critical option it does not know, and ssh
// refuses a host certificate with any critical option.
fn supported(host: bool, (name, data): &Pair<'_>) -> bool {
    !host
        && match *name {
            b"force-command" | b"source-address" => option_text(data).is_some(),
            b"verify-required" => data.is_empty(),
            _ => false,
        }
}

fn limited(c: &Certificate<'_>) -> bool {
    let anywhere = |list: &[u8]| {
        list.split(|b| *b == b',')
            .any(|p| matches!(p, b"0.0.0.0/0" | b"::/0"))
    };
    c.critical.iter().any(|(name, data)| match *name {
        b"force-command" => true,
        b"source-address" => option_text(data).is_some_and(|list| !anywhere(list)),
        _ => false,
    }) || !c.extensions.iter().any(|(n, _)| n.starts_with(b"permit-"))
}

fn classify(c: &Certificate<'_>, hardware: bool, now: u64, entry: &mut Entry) {
    let findings = &mut entry.findings;
    if c.weak_authority {
        findings.push(Finding::WeakAuthority);
    }
    if c.sha1_signature {
        findings.push(Finding::Sha1Signature);
    }
    if now >= c.before {
        findings.push(Finding::Expired);
    } else if now < c.after {
        findings.push(Finding::NotYetValid);
    }
    if c.before == u64::MAX {
        findings.push(Finding::NeverExpires);
    } else {
        // Without a start date, only the remaining time is known.
        let start = if c.after == 0 { now } else { c.after };
        if c.before.saturating_sub(start) > LONG_LIFETIME_SECONDS {
            entry.advisories.push(Advisory::LongLifetime);
        }
    }
    if c.names.is_empty() {
        findings.push(Finding::NoNames);
    }
    if c.host && c.names.iter().any(|n| radar::every_host_pattern(n)) {
        findings.push(Finding::EveryHost);
    }
    if !c.critical.iter().all(|option| supported(c.host, option)) {
        findings.push(Finding::UnsupportedCritical);
    }
    if hardware && c.extensions.iter().any(|(n, _)| *n == b"no-touch-required") {
        findings.push(Finding::TouchNotRequired);
    }
    if !c.host && !limited(c) {
        entry.advisories.push(Advisory::Unrestricted);
    }
}

fn parse_line(number: usize, line: &str) -> Result<KeyText<'_>, Entry> {
    let bad = |algorithm, finding| Err(Entry::unusable(number, algorithm, finding));
    let mut fields = line.split(radar::is_blank).filter(|f| !f.is_empty());
    let kind = fields.next().unwrap_or("");
    let Some((name, label)) = credential::certificate_type(kind) else {
        return match radar::parse_key(line) {
            Ok(key) => bad(key.name, Finding::NotCertificate),
            Err(_) => bad("unrecognized", Finding::Malformed),
        };
    };
    let blob = fields.next().unwrap_or("");
    if !radar::blob_framing(blob) {
        return bad(name, Finding::Malformed);
    }
    Ok(KeyText { name, label, blob })
}

/// Review bounded text at a caller-supplied Unix time.
pub fn review(input: &str, now: u64) -> Result<Report, Error> {
    let numbered = radar::entry_lines(input)?;
    let parsed: Vec<_> = numbered
        .iter()
        .map(|(number, line)| parse_line(*number, line))
        .collect();
    let keys: Vec<_> = parsed.iter().map(|p| p.as_ref().ok().copied()).collect();
    let entries = numbered
        .iter()
        .zip(parsed)
        .zip(radar::decode(&keys)?)
        .map(|(((number, _), key), decoded)| {
            let key = match key {
                Ok(key) => key,
                Err(entry) => return entry,
            };
            let Some(decoded) = decoded else {
                return Entry::unusable(*number, key.name, Finding::RejectedByOpenssh);
            };
            // OpenSSH has already verified the signature over these bytes.
            let blob = unbase64(key.blob).unwrap_or_default();
            let Some(certificate) = parse(key.name, &blob) else {
                return Entry::unusable(*number, key.name, Finding::Malformed);
            };
            let mut entry = Entry {
                line: *number,
                algorithm: key.name,
                bits: Some(decoded.bits),
                hardware_backed: key.hardware_backed(),
                findings: Vec::new(),
                advisories: Vec::new(),
            };
            key.strength(decoded.bits, &mut entry.findings, &mut entry.advisories);
            classify(&certificate, key.hardware_backed(), now, &mut entry);
            entry
        })
        .collect();
    Ok(Report { entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    const NAME: &str = "ssh-ed25519-cert-v01@openssh.com";
    const NOW: u64 = 1_797_000_000;
    const DAY: u64 = 86_400;

    fn string(data: &[u8]) -> Vec<u8> {
        [&(data.len() as u32).to_be_bytes()[..], data].concat()
    }
    fn list(items: &[&[u8]]) -> Vec<u8> {
        items.iter().flat_map(|i| string(i)).collect()
    }
    fn blob(kind: u32, names: &[&[u8]], times: (u64, u64), critical: &[&[u8]]) -> Vec<u8> {
        [
            list(&[NAME.as_bytes(), &[1; 32], &[2; 32]]),
            7u64.to_be_bytes().to_vec(),
            kind.to_be_bytes().to_vec(),
            string(b"id\"\n        Valid: forever"),
            string(&list(names)),
            times.0.to_be_bytes().to_vec(),
            times.1.to_be_bytes().to_vec(),
            string(&list(critical)),
            string(&list(&[b"permit-pty", b""])),
            string(b""),
            string(&list(&[b"ssh-ed25519", &[3; 32]])),
            string(&list(&[b"ssh-ed25519", &[4; 64]])),
        ]
        .concat()
    }
    fn labels(blob: &[u8]) -> (Vec<&'static str>, Vec<&'static str>) {
        let mut entry = Entry::unusable(1, NAME, Finding::Malformed);
        entry.findings.clear();
        classify(&parse(NAME, blob).unwrap(), false, NOW, &mut entry);
        (
            entry.findings.iter().map(|f| f.label()).collect(),
            entry.advisories.iter().map(|a| a.label()).collect(),
        )
    }
    const OPEN: &str = "no_source_command_or_restrict_limit";

    #[test]
    fn validity_boundaries() {
        let user = |after, before| labels(&blob(1, &[b"me"], (after, before), &[]));
        for (after, before, findings, long) in [
            (NOW, NOW + 1, vec![], false),
            (NOW - 1, NOW, vec!["expired"], false),
            (NOW + 1, NOW + 2, vec!["not_yet_valid"], false),
            (NOW + 2, NOW + 1, vec!["not_yet_valid"], false),
            (0, u64::MAX, vec!["never_expires"], false),
            (
                NOW + 1,
                u64::MAX,
                vec!["not_yet_valid", "never_expires"],
                false,
            ),
            (NOW, NOW + 30 * DAY, vec![], false),
            (NOW - 1, NOW + 30 * DAY, vec![], true),
            (0, NOW + 30 * DAY, vec![], false),
            (0, NOW + 30 * DAY + 1, vec![], true),
            (NOW - 90 * DAY, NOW, vec!["expired"], true),
        ] {
            let (found, advice) = user(after, before);
            assert_eq!(found, findings, "{after} {before}");
            let wanted = if long {
                vec!["valid_for_more_than_30_days", OPEN]
            } else {
                vec![OPEN]
            };
            assert_eq!(advice, wanted, "{after} {before}");
        }
    }
    #[test]
    fn names_and_critical_options() {
        let times = (NOW, NOW + 60);
        let check = |kind, names: &[&[u8]], critical: &[&[u8]]| {
            labels(&blob(kind, names, times, critical)).0
        };
        assert_eq!(check(1, &[], &[]), ["no_names_listed"]);
        assert_eq!(check(2, &[], &[]), ["no_names_listed"]);
        // A user name is compared literally, so "*" is not a wildcard there.
        assert_eq!(check(1, &[b"*"], &[]), [""; 0]);
        assert_eq!(check(2, &[b"a.b", b"*"], &[]), ["matches_every_host"]);
        assert_eq!(check(2, &[b"*.b"], &[]), [""; 0]);
        let command = string(b"/bin/true");
        let good: &[&[u8]] = &[b"force-command", &command, b"verify-required", b""];
        assert_eq!(check(1, &[b"me"], good), [""; 0]);
        for (kind, critical) in [
            (2, good),
            (1, &[&b"other@x"[..], b""][..]),
            (1, &[&b"force-command"[..], b"raw"][..]),
            (1, &[&b"source-address"[..], b""][..]),
            (1, &[&b"verify-required"[..], b"x"][..]),
        ] {
            assert_eq!(
                check(kind, &[b"me"], critical),
                ["unsupported_critical_option"]
            );
        }
    }
    #[test]
    fn limits_are_recognized() {
        let advice = |value: &[u8]| {
            let data = string(value);
            labels(&blob(
                1,
                &[b"me"],
                (NOW, NOW + 60),
                &[b"source-address", &data],
            ))
            .1
        };
        assert_eq!(advice(b"192.0.2.0/24"), [""; 0]);
        assert_eq!(advice(b"192.0.2.0/24,::/0"), [OPEN]);
        assert_eq!(advice(b"0.0.0.0/0"), [OPEN]);
    }
    #[test]
    fn authority_strength() {
        let rsa = |n: &[u8]| weak_authority(&list(&[b"ssh-rsa", &[1, 0, 1], n]));
        let modulus = |first: u8, bytes: usize| {
            let mut n = vec![0, first];
            n.resize(bytes + 1, 1);
            n
        };
        assert_eq!(rsa(&modulus(0x80, 256)), Some(false));
        assert_eq!(rsa(&modulus(0x7f, 256)), Some(true));
        assert_eq!(rsa(&modulus(0x80, 128)), Some(true));
        assert_eq!(rsa(&[]), Some(true));
        assert_eq!(weak_authority(&list(&[b"ssh-dss"])), Some(true));
        assert_eq!(weak_authority(&list(&[b"ssh-ed25519"])), Some(false));
        assert_eq!(weak_authority(b"x"), None);
    }
    #[test]
    fn framing_is_exact() {
        let good = blob(1, &[b"me"], (0, 1), &[]);
        assert!(parse(NAME, &good).is_some());
        for end in 0..good.len() {
            assert!(parse(NAME, &good[..end]).is_none(), "{end}");
        }
        assert!(parse(NAME, &[&good[..], &[0]].concat()).is_none());
        assert!(parse("ssh-rsa-cert-v01@openssh.com", &good).is_none());
        for kind in [0, 3, u32::MAX] {
            assert!(parse(NAME, &blob(kind, &[], (0, 1), &[])).is_none());
        }
        assert!(parse(NAME, &blob(1, &[], (0, 1), &[b"alone"])).is_none());
    }
    #[test]
    fn lines_are_classified() {
        for (line, algorithm, finding) in [
            ("ssh-ed25519 AAAA", "ssh-ed25519", Finding::NotCertificate),
            ("ssh-ed25519-cert-v01@openssh.com", NAME, Finding::Malformed),
            (
                "ssh-ed25519-cert-v01@openssh.com A.A",
                NAME,
                Finding::Malformed,
            ),
            (
                "cert-authority ssh-ed25519 AAAA",
                "unrecognized",
                Finding::Malformed,
            ),
            (
                "x-cert-v01@openssh.com AAAA",
                "unrecognized",
                Finding::Malformed,
            ),
        ] {
            let entry = parse_line(4, line).err().unwrap();
            assert_eq!((entry.line, entry.algorithm), (4, algorithm), "{line}");
            assert_eq!(entry.findings, [finding], "{line}");
        }
        assert!(parse_line(1, "ssh-ed25519-cert-v01@openssh.com \t AAAA note").is_ok());
    }
    // Deterministic mutation sweep: parsing must never panic on any framing.
    #[test]
    fn mutated_blobs_never_panic() {
        let seed = blob(
            1,
            &[b"me", b"you"],
            (1, 2),
            &[b"force-command", b"\0\0\0\x01x"],
        );
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..50_000 {
            let mut data = seed.clone();
            for _ in 0..3 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let at = (state >> 8) as usize % data.len();
                data[at] = [0, 1, 0x7f, 0xff][(state >> 40) as usize % 4];
            }
            if let Some(certificate) = parse(NAME, &data) {
                let mut entry = Entry::unusable(1, NAME, Finding::Malformed);
                classify(&certificate, true, NOW, &mut entry);
            }
        }
    }
}
