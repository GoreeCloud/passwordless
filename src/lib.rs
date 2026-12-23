#![forbid(unsafe_code)]
use std::io::{self, Read};
pub mod anchorvault;
pub mod authority;
pub mod certificates;
pub mod credential;
pub mod fresh;
pub mod freshguard;
pub mod keycompare;
pub mod knownhosts;
pub mod ledger;
pub mod local;
pub mod policy;
pub mod policyvault;
pub mod proof;
pub mod radar;
pub mod recovery;
pub mod recoveryanchor;
pub mod recoveryapprove;
pub mod recoveryseal;
pub mod recoverytoken;
pub mod registry;
pub mod signer;
pub mod ssh_profile;
pub mod trust;
mod trustproof;

pub const INPUT_LIMIT: usize = 65_536;
pub const CHECKS: [&str; 5] = [
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "permitrootlogin",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    Baseline,
    Review,
    Unknown,
}
impl Finding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Review => "review",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Assessment {
    pub findings: [Finding; 5],
    pub ambiguous: bool,
}
impl Assessment {
    pub fn status(&self) -> &'static str {
        if self.ambiguous || self.findings.contains(&Finding::Unknown) {
            "insufficient_evidence"
        } else if self.findings.contains(&Finding::Review) {
            "review_required"
        } else {
            "selected_baseline_only"
        }
    }
}

pub fn bounded_input(reader: impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader
        .take((INPUT_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > INPUT_LIMIT
        || bytes
            .iter()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or oversized input",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
}

// Consumes an untrusted normalized sshd -T transcript, not sshd_config.
// Never infer effective server state or authorization from this input.
pub fn assess(input: &str) -> Assessment {
    let mut findings = [Finding::Unknown; 5];
    let mut seen = [false; 5];
    let mut ambiguous = false;
    for line in input.lines() {
        let mut parts = line.split_ascii_whitespace();
        let Some(key) = parts.next() else { continue };
        if key.eq_ignore_ascii_case("match")
            || key.eq_ignore_ascii_case("include")
            || key.starts_with('#')
        {
            ambiguous = true;
        }
        let Some(i) = CHECKS.iter().position(|k| k.eq_ignore_ascii_case(key)) else {
            continue;
        };
        if seen[i] || key != CHECKS[i] {
            findings[i] = Finding::Unknown;
            seen[i] = true;
            ambiguous = true;
            continue;
        }
        seen[i] = true;
        let value = parts.next();
        if parts.next().is_some() {
            ambiguous = true;
            continue;
        }
        findings[i] = match (i, value) {
            (0 | 1 | 3, Some("no")) | (2, Some("yes")) | (4, Some("no")) => Finding::Baseline,
            (0 | 1 | 3, Some("yes"))
            | (2, Some("no"))
            | (
                4,
                Some("yes" | "prohibit-password" | "without-password" | "forced-commands-only"),
            ) => Finding::Review,
            _ => Finding::Unknown,
        };
    }
    Assessment {
        findings,
        ambiguous,
    }
}

pub fn migration_status(a: &Assessment) -> &'static str {
    if a.status() == "insufficient_evidence" {
        "blocked_insufficient_evidence"
    } else if a.findings[2] != Finding::Baseline {
        "blocked_public_key_not_confirmed"
    } else {
        "manual_review_required"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitemptypasswords no\npermitrootlogin no\n";
    #[test]
    fn baseline_is_not_authorization() {
        let a = assess(SAMPLE);
        assert_eq!(a.status(), "selected_baseline_only");
        assert_eq!(migration_status(&a), "manual_review_required");
    }
    #[test]
    fn mixed_case_duplicate_is_ambiguous() {
        let a = assess(&format!("{SAMPLE}PasswordAuthentication yes"));
        assert!(a.ambiguous);
        assert_eq!(a.findings[0], Finding::Unknown);
    }
    #[test]
    fn control_bytes_rejected() {
        assert!(bounded_input(&[27][..]).is_err());
    }
    #[test]
    fn missing_is_unknown() {
        assert_eq!(assess("").status(), "insufficient_evidence");
    }
    #[test]
    fn duplicate_even_same_is_unknown() {
        let a = assess(&format!("{SAMPLE}passwordauthentication no"));
        assert_eq!(a.findings[0], Finding::Unknown);
        assert!(a.ambiguous);
    }
    #[test]
    fn duplicates_cannot_restore() {
        let a = assess(&format!(
            "{SAMPLE}passwordauthentication yes\npasswordauthentication no"
        ));
        assert_eq!(a.findings[0], Finding::Unknown);
    }
    #[test]
    fn raw_include_refused() {
        assert!(assess(&format!("{SAMPLE}Include /etc/ssh/x")).ambiguous);
    }
    #[test]
    fn raw_match_refused() {
        assert!(assess(&format!("{SAMPLE}Match User root")).ambiguous);
    }
    #[test]
    fn raw_comments_refused() {
        assert!(assess(&format!("# raw\n{SAMPLE}")).ambiguous);
    }
    #[test]
    fn unsupported_value_unknown() {
        assert_eq!(
            assess(&SAMPLE.replace("pubkeyauthentication yes", "pubkeyauthentication unbound"))
                .findings[2],
            Finding::Unknown
        );
    }
    #[test]
    fn multiple_values_unknown() {
        assert_eq!(
            assess(&SAMPLE.replace("permitrootlogin no", "permitrootlogin no yes")).status(),
            "insufficient_evidence"
        );
    }
    #[test]
    fn interactive_requires_review() {
        assert_eq!(
            assess(&SAMPLE.replace(
                "kbdinteractiveauthentication no",
                "kbdinteractiveauthentication yes"
            ))
            .status(),
            "review_required"
        );
    }
    #[test]
    fn no_public_key_blocks() {
        assert_eq!(
            migration_status(&assess(
                &SAMPLE.replace("pubkeyauthentication yes", "pubkeyauthentication no")
            )),
            "blocked_public_key_not_confirmed"
        );
    }
    #[test]
    fn root_password_prohibition_not_no_root() {
        assert_eq!(
            assess(&SAMPLE.replace("permitrootlogin no", "permitrootlogin prohibit-password"))
                .findings[4],
            Finding::Review
        );
    }
    #[test]
    fn size_cap() {
        assert!(bounded_input(&vec![b'a'; INPUT_LIMIT + 1][..]).is_err());
        assert_eq!(
            bounded_input(&vec![b'a'; INPUT_LIMIT][..]).unwrap().len(),
            INPUT_LIMIT
        );
    }
    #[test]
    fn invalid_bytes() {
        assert!(bounded_input(&[0xff][..]).is_err());
        assert!(bounded_input(&[0][..]).is_err());
    }
    #[test]
    fn untrusted_values_not_reflected() {
        assert_eq!(
            assess("passwordauthentication SECRET").findings[0],
            Finding::Unknown
        );
    }
}
