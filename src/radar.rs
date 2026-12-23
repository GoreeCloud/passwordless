//! CredentialRadar: read-only review of one explicitly supplied authorized_keys
//! file. Reports line numbers and fixed labels only; never key material,
//! fingerprints, comments, option values, trust or authorization.
use crate::credential;

pub const ENTRY_LIMIT: usize = 256;
pub const EXPIRY_WARNING_SECONDS: i64 = 30 * 86_400;
// Local civil time can lead UTC by 14 hours and trail it by 12.
const MAX_AHEAD_SECONDS: i64 = 14 * 3_600;
const MAX_BEHIND_SECONDS: i64 = 12 * 3_600;
// Fixed all-zero public encoding. It must always be observed under tag L0, so a
// broken inspector can never be reported as a file full of rejected keys.
const SENTINEL: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA L0\n";

const TYPES: &[(&str, &str)] = &[
    ("ssh-ed25519", "ED25519"),
    ("ssh-rsa", "RSA"),
    ("ssh-dss", "DSA"),
    ("ecdsa-sha2-nistp256", "ECDSA"),
    ("ecdsa-sha2-nistp384", "ECDSA"),
    ("ecdsa-sha2-nistp521", "ECDSA"),
    ("sk-ssh-ed25519@openssh.com", "ED25519-SK"),
    ("sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA-SK"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Input,
    HostInput,
    CertificateInput,
    FileHeaders,
    PrivateKey,
    TooManyEntries,
    Unavailable,
    UnexpectedOutput,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Input => "invalid_authorized_keys_input",
            Self::HostInput => "invalid_known_hosts_input",
            Self::CertificateInput => "invalid_certificates_input",
            Self::FileHeaders => "two_to_sixteen_file_headers_required",
            Self::PrivateKey => "private_key_material_refused",
            Self::TooManyEntries => "too_many_entries",
            Self::Unavailable => "inspection_unavailable",
            Self::UnexpectedOutput => "unexpected_inspector_output",
        }
    }
}

/// Conditions that need a decision before the entry is relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    Malformed,
    UnsupportedType,
    UnusableOptions,
    OptionUnverified,
    RejectedByOpenssh,
    WeakKey,
    Expired,
    ExpiresSoon,
    ExpiryAmbiguous,
    DuplicateKey,
    CertificateAuthority,
    TouchNotRequired,
    EveryHost,
    AlsoRevoked,
    ConflictingKey,
    LimitedInSome,
    ExpiresInSome,
    AuthorityInSome,
    NotCertificate,
    WeakAuthority,
    Sha1Signature,
    NotYetValid,
    NeverExpires,
    NoNames,
    UnsupportedCritical,
}
impl Finding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed_entry",
            Self::UnsupportedType => "unsupported_key_type",
            Self::UnusableOptions => "unusable_options",
            Self::OptionUnverified => "option_value_unverified",
            Self::RejectedByOpenssh => "rejected_by_openssh",
            Self::WeakKey => "weak_key",
            Self::Expired => "expired",
            Self::ExpiresSoon => "expires_within_30_days",
            Self::ExpiryAmbiguous => "expiry_depends_on_server_time_zone",
            Self::DuplicateKey => "duplicate_key",
            Self::CertificateAuthority => "trusts_certificate_authority",
            Self::TouchNotRequired => "touch_not_required",
            Self::EveryHost => "matches_every_host",
            Self::AlsoRevoked => "key_also_marked_revoked",
            Self::ConflictingKey => "different_key_for_same_host",
            Self::LimitedInSome => "limited_in_some_files_only",
            Self::ExpiresInSome => "expires_in_some_files_only",
            Self::AuthorityInSome => "authority_in_some_files_only",
            Self::NotCertificate => "not_a_certificate",
            Self::WeakAuthority => "weak_authority_key",
            Self::Sha1Signature => "sha1_signature",
            Self::NotYetValid => "not_yet_valid",
            Self::NeverExpires => "never_expires",
            Self::NoNames => "no_names_listed",
            Self::UnsupportedCritical => "unsupported_critical_option",
        }
    }
}

/// Hardening opportunities that are normal in existing files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advisory {
    NoExpiry,
    Unrestricted,
    RsaBelow3072,
    HostsVisible,
    SharedKey,
    MarkedRevoked,
    LongLifetime,
}
impl Advisory {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoExpiry => "no_expiry",
            Self::Unrestricted => "no_source_command_or_restrict_limit",
            Self::RsaBelow3072 => "rsa_below_3072_bits",
            Self::HostsVisible => "host_names_not_hashed",
            Self::SharedKey => "key_used_on_several_lines",
            Self::MarkedRevoked => "marked_revoked",
            Self::LongLifetime => "valid_for_more_than_30_days",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub line: usize,
    /// Fixed algorithm name, or "unrecognized".
    pub algorithm: &'static str,
    pub bits: Option<u32>,
    pub hardware_backed: bool,
    pub findings: Vec<Finding>,
    pub advisories: Vec<Advisory>,
}
impl Entry {
    pub(crate) fn unusable(line: usize, algorithm: &'static str, finding: Finding) -> Self {
        Self {
            line,
            algorithm,
            bits: None,
            hardware_backed: false,
            findings: vec![finding],
            advisories: Vec::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub entries: Vec<Entry>,
}
impl Report {
    pub fn status(&self) -> &'static str {
        if self.entries.is_empty() {
            "no_entries"
        } else if self.entries.iter().any(|e| !e.findings.is_empty()) {
            "review_required"
        } else if self.entries.iter().any(|e| !e.advisories.is_empty()) {
            "advisories_only"
        } else {
            "no_selected_findings"
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub certificate_authority: bool,
    pub limited: bool,
    touch_waived: bool,
    unverified: bool,
    pub expiry: Option<(i64, bool)>,
}

/// One public key as written, before OpenSSH has decoded it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct KeyText<'a> {
    pub name: &'static str,
    pub label: &'static str,
    pub blob: &'a str,
}
impl KeyText<'_> {
    pub fn hardware_backed(&self) -> bool {
        self.name.starts_with("sk-")
    }
    pub fn strength(&self, bits: u32, findings: &mut Vec<Finding>, advisories: &mut Vec<Advisory>) {
        match self.label.trim_end_matches("-CERT") {
            "DSA" => findings.push(Finding::WeakKey),
            "RSA" if bits < 2048 => findings.push(Finding::WeakKey),
            "RSA" if bits < 3072 => advisories.push(Advisory::RsaBelow3072),
            _ => {}
        }
    }
}

pub(crate) struct Candidate<'a> {
    pub line: usize,
    pub key: KeyText<'a>,
    pub options: Options,
}

pub(crate) fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

// Split at the first blank outside double quotes, as sshd does.
fn split_options(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if bytes.get(i + 1) == Some(&b'"') => i += 1,
            b'"' => quoted = !quoted,
            b' ' | b'\t' if !quoted => {
                return Some((&line[..i], line[i..].trim_start_matches(is_blank)))
            }
            _ => {}
        }
        i += 1;
    }
    None
}

// Consume one double-quoted value; return its raw content and the remainder.
fn quoted_value(input: &str) -> Option<(&str, &str)> {
    let rest = input.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if bytes.get(i + 1) == Some(&b'"') => i += 1,
            b'"' => return Some((&rest[..i], &rest[i + 1..])),
            _ => {}
        }
        i += 1;
    }
    None
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]. The flag is true when explicitly UTC.
fn parse_expiry(value: &str) -> Option<(i64, bool)> {
    let upper = value.to_ascii_uppercase();
    let (digits, utc) = match upper.strip_suffix('Z').or(upper.strip_suffix("UTC")) {
        Some(d) => (d, true),
        None => (upper.as_str(), false),
    };
    if !matches!(digits.len(), 8 | 12 | 14) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = |from: usize, to: usize| -> i64 {
        digits.get(from..to).map_or(0, |s| s.parse().unwrap_or(0))
    };
    let (year, month, day) = (number(0, 4), number(4, 6), number(6, 8));
    let (hour, minute, second) = (number(8, 10), number(10, 12), number(12, 14));
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 61
    {
        return None;
    }
    // Days past month end roll forward, matching mktime normalization.
    let days = days_from_civil(year, month, 1) + day - 1;
    Some((days * 86_400 + hour * 3_600 + minute * 60 + second, utc))
}

fn valid_port(port: &str) -> bool {
    port == "*" || (!port.starts_with(['0', '+']) && port.parse::<u16>().is_ok())
}

// Forms sshd accepts on every server. Others, such as service-name ports, may
// still be valid there, so they are reported as unverified and never guessed.
fn plainly_valid(name: &str, value: &str) -> bool {
    match name {
        "environment" => value.split_once('=').is_some_and(|(key, _)| {
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }),
        "tunnel" => {
            value == "any"
                || (value.len() <= 6
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && !value.is_empty())
        }
        "permitlisten" if valid_port(value) => true,
        _ => value.rsplit_once(':').is_some_and(|(host, port)| {
            let name = match host.strip_prefix('[') {
                Some(inner) => inner.strip_suffix(']').unwrap_or(""),
                None if host.contains(':') => "",
                None => host,
            };
            valid_port(port)
                && (1..=255).contains(&name.len())
                && !name.contains(['[', ']', '/', ' ', '\t'])
        }),
    }
}

// Follows sshauthopt_parse: unknown, unquoted or repeated single-use options
// make sshd ignore the whole entry. Empty comma slots are skipped, not errors.
fn parse_options(input: &str) -> Option<Options> {
    let mut out = Options::default();
    let mut single_use = [false; 3];
    let mut rest = input;
    loop {
        rest = rest.trim_start_matches(',');
        if rest.is_empty() {
            return Some(out);
        }
        let end = rest.find([',', '=']).unwrap_or(rest.len());
        let name = rest[..end].to_ascii_lowercase();
        let after = &rest[end..];
        let next = if let Some(raw) = after.strip_prefix('=') {
            let (value, next) = quoted_value(raw)?;
            match name.as_str() {
                "command" | "from" | "principals" => {
                    let i = usize::from(name != "command") + usize::from(name == "principals");
                    if std::mem::replace(&mut single_use[i], true) {
                        return None;
                    }
                    if value.is_empty() && name != "command" {
                        return None;
                    }
                    // A match-anything source is not a limit.
                    out.limited |= match name.as_str() {
                        "command" => true,
                        "from" => !value
                            .split(',')
                            .any(|p| matches!(p.trim(), "*" | "0.0.0.0/0" | "::/0")),
                        _ => false,
                    };
                }
                "expiry-time" => {
                    let parsed = parse_expiry(value)?;
                    // OpenSSH keeps the earliest of repeated expiry times.
                    out.expiry = Some(match out.expiry {
                        Some(previous) if previous.0 <= parsed.0 => previous,
                        _ => parsed,
                    });
                }
                "environment" | "permitopen" | "permitlisten" | "tunnel" => {
                    out.unverified |= !plainly_valid(&name, value);
                }
                _ => return None,
            }
            next
        } else {
            match name.as_str() {
                "restrict" => out.limited = true,
                "cert-authority" => out.certificate_authority = true,
                "no-touch-required" => out.touch_waived = true,
                "touch-required" => out.touch_waived = false,
                "verify-required"
                | "no-verify-required"
                | "pty"
                | "no-pty"
                | "user-rc"
                | "no-user-rc"
                | "agent-forwarding"
                | "no-agent-forwarding"
                | "port-forwarding"
                | "no-port-forwarding"
                | "x11-forwarding"
                | "no-x11-forwarding" => {}
                _ => return None,
            }
            after
        };
        if !next.is_empty() && !next.starts_with(',') {
            return None;
        }
        rest = next;
    }
}

fn known_type(token: &str) -> Option<(&'static str, &'static str)> {
    TYPES.iter().copied().find(|(name, _)| *name == token)
}
fn certificate_type(token: &str) -> bool {
    token.ends_with("-cert-v01@openssh.com")
}

// Transport framing only; OpenSSH owns all actual key decoding.
pub(crate) fn blob_framing(blob: &str) -> bool {
    !blob.is_empty()
        && blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}
/// A pattern made only of wildcards, such as "*", matches any host name.
pub(crate) fn every_host_pattern(pattern: &[u8]) -> bool {
    pattern.contains(&b'*') && pattern.iter().all(|b| matches!(b, b'*' | b'?'))
}

/// Parse "keytype base64 [comment]". The comment may hold any text.
pub(crate) fn parse_key(text: &str) -> Result<KeyText<'_>, (&'static str, Finding)> {
    let mut fields = text.split(is_blank).filter(|f| !f.is_empty());
    let kind = fields.next().unwrap_or("");
    let Some((name, label)) = known_type(kind) else {
        return Err((
            "unrecognized",
            if certificate_type(kind) {
                Finding::UnsupportedType
            } else {
                Finding::Malformed
            },
        ));
    };
    let blob = fields.next().unwrap_or("");
    if !blob_framing(blob) {
        return Err((name, Finding::Malformed));
    }
    Ok(KeyText { name, label, blob })
}

pub(crate) fn parse_line(number: usize, line: &str) -> Result<Candidate<'_>, Entry> {
    let bad = |(algorithm, finding)| Entry::unusable(number, algorithm, finding);
    let first = line.split(is_blank).next().unwrap_or("");
    let (options, key) = if known_type(first).is_some() || certificate_type(first) {
        (None, line)
    } else {
        let (options, key) =
            split_options(line).ok_or_else(|| bad(("unrecognized", Finding::Malformed)))?;
        (Some(options), key)
    };
    let key = parse_key(key).map_err(bad)?;
    let options = match options {
        None => Options::default(),
        Some(text) => {
            parse_options(text).ok_or_else(|| bad((key.name, Finding::UnusableOptions)))?
        }
    };
    Ok(Candidate {
        line: number,
        key,
        options,
    })
}

fn expiry_finding((at, utc): (i64, bool), now: i64) -> Option<Finding> {
    let (earliest, latest) = if utc {
        (at, at)
    } else {
        (at - MAX_AHEAD_SECONDS, at + MAX_BEHIND_SECONDS)
    };
    if now >= latest {
        Some(Finding::Expired)
    } else if now >= earliest {
        Some(Finding::ExpiryAmbiguous)
    } else if earliest - now <= EXPIRY_WARNING_SECONDS {
        Some(Finding::ExpiresSoon)
    } else {
        None
    }
}

struct Observed<'a> {
    bits: u32,
    fingerprint: &'a str,
    label: &'a str,
}

// "<bits> SHA256:<43 characters> L<index> (<LABEL>)" with tags we supplied.
fn parse_output(text: &str, count: usize) -> Result<Vec<Option<Observed<'_>>>, Error> {
    let mut out: Vec<Option<Observed>> = Vec::new();
    out.resize_with(count + 1, || None);
    for line in text.lines() {
        let mut fields = line.split(' ');
        let observed = (|| {
            let bits = fields.next()?.parse::<u32>().ok()?;
            let fingerprint = fields.next()?.strip_prefix("SHA256:")?;
            let index = fields.next()?.strip_prefix('L')?.parse::<usize>().ok()?;
            let label = fields.next()?.strip_prefix('(')?.strip_suffix(')')?;
            (fields.next().is_none() && fingerprint.len() == 43).then_some((
                index,
                Observed {
                    bits,
                    fingerprint,
                    label,
                },
            ))
        })();
        let (index, observed) = observed.ok_or(Error::UnexpectedOutput)?;
        let slot = out.get_mut(index).ok_or(Error::UnexpectedOutput)?;
        if slot.replace(observed).is_some() {
            return Err(Error::UnexpectedOutput);
        }
    }
    if out[0].is_none() {
        return Err(Error::Unavailable);
    }
    Ok(out)
}

/// Number of entry lines in input that holds no private key.
pub(crate) fn entry_count(input: &str) -> Result<usize, Error> {
    if input.contains("PRIVATE KEY-----") {
        return Err(Error::PrivateKey);
    }
    Ok(input
        .lines()
        .map(|line| line.trim_start_matches(is_blank))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count())
}

/// Numbered lines that hold an entry, without blanks and comments.
pub(crate) fn entry_lines(input: &str) -> Result<Vec<(usize, &str)>, Error> {
    if input.contains("PRIVATE KEY-----") {
        return Err(Error::PrivateKey);
    }
    let lines: Vec<_> = input
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim_start_matches(is_blank)))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .take(ENTRY_LIMIT + 1)
        .collect();
    if lines.len() > ENTRY_LIMIT {
        return Err(Error::TooManyEntries);
    }
    Ok(lines)
}

pub(crate) struct Decoded {
    pub bits: u32,
    pub fingerprint: String,
}

/// Decode every key in one bounded OpenSSH call. None means OpenSSH refused it.
pub(crate) fn decode(keys: &[Option<KeyText<'_>>]) -> Result<Vec<Option<Decoded>>, Error> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut batch = String::from(SENTINEL);
    for (i, key) in keys.iter().enumerate() {
        if let Some(key) = key {
            batch.push_str(&format!("{} {} L{}\n", key.name, key.blob, i + 1));
        }
    }
    let text = credential::keygen("-l", &batch).map_err(|e| match e {
        credential::InspectError::UnexpectedOutput => Error::UnexpectedOutput,
        _ => Error::Unavailable,
    })?;
    let observed = parse_output(&text, keys.len())?;
    keys.iter()
        .zip(&observed[1..])
        .map(|(key, observed)| match (key, observed) {
            (_, None) => Ok(None),
            (Some(key), Some(o)) if key.label == o.label => Ok(Some(Decoded {
                bits: o.bits,
                fingerprint: o.fingerprint.to_owned(),
            })),
            _ => Err(Error::UnexpectedOutput),
        })
        .collect()
}

/// Review bounded text at a caller-supplied Unix time.
pub fn review(input: &str, now: i64) -> Result<Report, Error> {
    let parsed: Vec<_> = entry_lines(input)?
        .into_iter()
        .map(|(number, line)| parse_line(number, line))
        .collect();
    let keys: Vec<_> = parsed
        .iter()
        .map(|p| p.as_ref().ok().map(|c| c.key))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    let entries = parsed
        .into_iter()
        .zip(decode(&keys)?)
        .map(|(item, decoded)| match (item, decoded) {
            (Err(entry), _) => entry,
            (Ok(c), None) => Entry::unusable(c.line, c.key.name, Finding::RejectedByOpenssh),
            (Ok(c), Some(d)) => classify(&c, d.bits, !seen.insert(d.fingerprint), now),
        })
        .collect();
    Ok(Report { entries })
}

fn classify(c: &Candidate<'_>, bits: u32, duplicate: bool, now: i64) -> Entry {
    let hardware_backed = c.key.hardware_backed();
    let mut findings = Vec::new();
    let mut advisories = Vec::new();
    c.key.strength(bits, &mut findings, &mut advisories);
    if c.options.unverified {
        findings.push(Finding::OptionUnverified);
    }
    match c.options.expiry {
        Some(expiry) => findings.extend(expiry_finding(expiry, now)),
        None => advisories.push(Advisory::NoExpiry),
    }
    if duplicate {
        findings.push(Finding::DuplicateKey);
    }
    if c.options.certificate_authority {
        findings.push(Finding::CertificateAuthority);
    }
    if c.options.touch_waived && (hardware_backed || c.options.certificate_authority) {
        findings.push(Finding::TouchNotRequired);
    }
    if !c.options.limited {
        advisories.push(Advisory::Unrestricted);
    }
    Entry {
        line: c.line,
        algorithm: c.key.name,
        bits: Some(bits),
        hardware_backed,
        findings,
        advisories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_797_000_000; // 2026-12-11T14:40:00Z

    #[test]
    fn civil_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(days_from_civil(2026, 12, 11) * 86_400 + 52_800, NOW);
    }
    #[test]
    fn expiry_formats() {
        assert_eq!(parse_expiry("20261211144000Z"), Some((NOW, true)));
        assert_eq!(parse_expiry("202612111440utc"), Some((NOW, true)));
        assert_eq!(parse_expiry("20261211"), Some((NOW - 52_800, false)));
        assert_eq!(parse_expiry("20270231Z"), parse_expiry("20270303Z"));
        for bad in [
            "",
            "Z",
            "2026121",
            "202612110",
            "20261311",
            "20260010",
            "20261200",
            "20261232",
            "202612112460",
            "202612112400",
            "+0261211",
            "19691231",
            "2026 211",
            "2026121114400",
        ] {
            assert_eq!(parse_expiry(bad), None, "{bad}");
        }
    }
    #[test]
    fn expiry_boundaries() {
        let day = 86_400;
        assert_eq!(expiry_finding((NOW, true), NOW), Some(Finding::Expired));
        assert_eq!(
            expiry_finding((NOW + 1, true), NOW),
            Some(Finding::ExpiresSoon)
        );
        assert_eq!(
            expiry_finding((NOW + 30 * day, true), NOW),
            Some(Finding::ExpiresSoon)
        );
        assert_eq!(expiry_finding((NOW + 30 * day + 1, true), NOW), None);
        assert_eq!(
            expiry_finding((NOW - 12 * 3_600, false), NOW),
            Some(Finding::Expired)
        );
        assert_eq!(
            expiry_finding((NOW - 12 * 3_600 + 1, false), NOW),
            Some(Finding::ExpiryAmbiguous)
        );
        assert_eq!(
            expiry_finding((NOW + 14 * 3_600, false), NOW),
            Some(Finding::ExpiryAmbiguous)
        );
        assert_eq!(
            expiry_finding((NOW + 14 * 3_600 + 1, false), NOW),
            Some(Finding::ExpiresSoon)
        );
    }
    #[test]
    fn options_accepted() {
        let o =
            parse_options(r#"RESTRICT,Command="echo \"a, b\"",no-PTY,environment="A=b""#).unwrap();
        assert!(o.limited && !o.certificate_authority);
        let o = parse_options(r#"expiry-time="20300101Z",expiry-time="20290101Z""#).unwrap();
        assert_eq!(o.expiry, parse_expiry("20290101Z"));
        assert!(parse_options("no-touch-required").unwrap().touch_waived);
        for commas in ["restrict,", ",restrict", ",,restrict,,,pty,,"] {
            assert!(parse_options(commas).unwrap().limited, "{commas}");
        }
        assert_eq!(parse_options(","), Some(Options::default()));
        assert!(
            parse_options(r#"from="10.0.0.0/8,!10.0.0.1""#)
                .unwrap()
                .limited
        );
    }
    #[test]
    fn match_anything_source_is_not_a_limit() {
        for value in ["*", "0.0.0.0/0", "::/0", "10.0.0.1,*"] {
            assert!(
                !parse_options(&format!(r#"from="{value}""#))
                    .unwrap()
                    .limited,
                "{value}"
            );
        }
        assert!(!parse_options(r#"principals="a""#).unwrap().limited);
    }
    #[test]
    fn server_dependent_values_are_unverified() {
        for (value, unverified) in [
            (r#"environment="A_1=b c""#, false),
            (r#"environment="=b""#, true),
            (r#"environment="Ab""#, true),
            (r#"environment="A-B=c""#, true),
            (r#"tunnel="any""#, false),
            (r#"tunnel="7""#, false),
            (r#"tunnel="x""#, true),
            (r#"tunnel="""#, true),
            (r#"permitlisten="8080""#, false),
            (r#"permitlisten="localhost:*""#, false),
            (r#"permitopen="[::1]:22""#, false),
            (r#"permitopen="localhost:65535""#, false),
            (r#"permitopen="8080""#, true),
            (r#"permitopen="localhost:0""#, true),
            (r#"permitopen="localhost:65536""#, true),
            (r#"permitopen="localhost:ssh""#, true),
            (r#"permitopen="::1:22""#, true),
            (r#"permitopen=":22""#, true),
            (r#"permitopen="[]:22""#, true),
        ] {
            assert_eq!(
                parse_options(value).unwrap().unverified,
                unverified,
                "{value}"
            );
        }
    }
    #[test]
    fn options_refused() {
        for bad in [
            "unknown",
            "restrictpty",
            "pty,unknown",
            r#"command="a"pty"#,
            r#"from="""#,
            r#"principals="""#,
            "no-restrict",
            "no-cert-authority",
            "command",
            "command=",
            "command=ls",
            r#"command="ls"#,
            r#"command="ls\""#,
            r#"command="ls"x"#,
            r#"command="a",command="b""#,
            r#"from="a",FROM="b""#,
            r#"principals="a",principals="b""#,
            r#"restrict="yes""#,
            r#"expiry-time="soon""#,
        ] {
            assert_eq!(parse_options(bad), None, "{bad}");
        }
    }
    #[test]
    fn quoted_blanks_do_not_end_options() {
        let line = r#"command="ls -l \" x",restrict 	ssh-ed25519 AAAA note"#;
        let c = parse_line(7, line).ok().unwrap();
        assert_eq!((c.line, c.key.name, c.key.blob), (7, "ssh-ed25519", "AAAA"));
        assert!(c.options.limited);
    }
    #[test]
    fn unusable_lines_are_classified() {
        for (line, algorithm, finding) in [
            ("garbage", "unrecognized", Finding::Malformed),
            ("restrict garbage AAAA", "unrecognized", Finding::Malformed),
            ("ssh-ed25519", "ssh-ed25519", Finding::Malformed),
            ("ssh-ed25519 ../../x", "ssh-ed25519", Finding::Malformed),
            (
                "bogus ssh-ed25519 AAAA",
                "ssh-ed25519",
                Finding::UnusableOptions,
            ),
            (
                "ssh-ed25519-cert-v01@openssh.com AAAA",
                "unrecognized",
                Finding::UnsupportedType,
            ),
            (
                "caf\u{e9} ssh-ed25519 AAAA",
                "ssh-ed25519",
                Finding::UnusableOptions,
            ),
            ("ssh-ed25519 AA\u{e9}A", "ssh-ed25519", Finding::Malformed),
        ] {
            let entry = parse_line(1, line).err().unwrap();
            assert_eq!(
                (entry.algorithm, &entry.findings[..]),
                (algorithm, &[finding][..])
            );
        }
    }
    #[test]
    fn long_and_non_english_text_does_not_hide_a_key() {
        for line in [
            "ssh-ed25519 AAAA Jos\u{e9}@laptop".to_owned(),
            format!("ssh-ed25519 AAAA {}", "a".repeat(30_000)),
            format!("command=\"{}\u{e9}\" ssh-ed25519 AAAA", "a".repeat(9_000)),
        ] {
            assert_eq!(parse_line(1, &line).ok().unwrap().key.blob, "AAAA");
        }
    }
    #[test]
    fn inspector_output_is_strict() {
        let fp = "A".repeat(43);
        let ok = format!("256 SHA256:{fp} L0 (ED25519)\n2048 SHA256:{fp} L2 (RSA)\n");
        let parsed = parse_output(&ok, 2).ok().unwrap();
        assert!(parsed[1].is_none());
        assert_eq!(parsed[2].as_ref().unwrap().bits, 2048);
        for bad in [
            format!("256 SHA256:{fp} L0 (ED25519)\n256 SHA256:{fp} L3 (RSA)\n"),
            format!("256 SHA256:{fp} L0 (ED25519)\n256 SHA256:{fp} L0 (ED25519)\n"),
            format!("256 SHA256:{fp} L0 (ED25519) extra\n"),
            format!("256 MD5:{fp} L0 (ED25519)\n"),
            "256 SHA256:short L0 (ED25519)\n".into(),
            "\n".into(),
        ] {
            assert_eq!(parse_output(&bad, 2).err(), Some(Error::UnexpectedOutput));
        }
        assert_eq!(parse_output("", 2).err(), Some(Error::Unavailable));
    }
    #[test]
    fn private_key_and_entry_count_refused() {
        assert_eq!(
            review("-----BEGIN OPENSSH PRIVATE KEY-----\n", NOW),
            Err(Error::PrivateKey)
        );
        assert_eq!(
            review(&"x\n".repeat(ENTRY_LIMIT + 1), NOW),
            Err(Error::TooManyEntries)
        );
        assert_eq!(review("\n # note\n", NOW).unwrap().status(), "no_entries");
    }
    // Deterministic mutation sweep: parsing must never panic on any framing.
    #[test]
    fn mutated_lines_never_panic() {
        let seed = br#"restrict,command="a \" b",from="10.0.0.1",expiry-time="20270101Z" ssh-ed25519 AAAAC3Nz= note"#;
        let alphabet = b"\\\",= \tZ0Aa*-\xc3\xa9";
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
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
            let _ = parse_line(1, &String::from_utf8_lossy(&line));
        }
    }
}
