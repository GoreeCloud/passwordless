//! Strict advisory local policy document format. Not an authorization engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub certificate_ttl_seconds: u32,
    pub offline_ttl_seconds: u32,
}

pub const DEFAULT: &str = "schema=1\ncertificate_ttl_seconds=900\noffline_ttl_seconds=0\nrequire_user_verification=true\nrequire_host_verification=true\nallow_agent_forwarding=false\n";
pub fn canonical(p: Policy) -> String {
    DEFAULT
        .replace(
            "certificate_ttl_seconds=900",
            &format!("certificate_ttl_seconds={}", p.certificate_ttl_seconds),
        )
        .replace(
            "offline_ttl_seconds=0",
            &format!("offline_ttl_seconds={}", p.offline_ttl_seconds),
        )
}
const KEYS: [&str; 6] = [
    "schema",
    "certificate_ttl_seconds",
    "offline_ttl_seconds",
    "require_user_verification",
    "require_host_verification",
    "allow_agent_forwarding",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    Syntax,
    Unknown,
    Duplicate,
    Missing,
    InvalidValue,
    Unsafe,
}
impl PolicyError {
    pub fn label(self) -> &'static str {
        match self {
            Self::Syntax => "invalid_syntax",
            Self::Unknown => "unknown_field",
            Self::Duplicate => "duplicate_field",
            Self::Missing => "missing_field",
            Self::InvalidValue => "invalid_value",
            Self::Unsafe => "outside_safety_bounds",
        }
    }
}
fn number(s: &str) -> Result<u32, PolicyError> {
    if s.is_empty()
        || s.len() > 10
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(PolicyError::InvalidValue);
    }
    s.parse().map_err(|_| PolicyError::InvalidValue)
}
pub fn validate(input: &str) -> Result<Policy, PolicyError> {
    let mut fields = [None; 6];
    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(PolicyError::Syntax)?;
        let i = KEYS
            .iter()
            .position(|key| *key == k)
            .ok_or(PolicyError::Unknown)?;
        if fields[i].replace(v).is_some() {
            return Err(PolicyError::Duplicate);
        }
    }
    if fields.iter().any(Option::is_none) {
        return Err(PolicyError::Missing);
    }
    let [Some(schema), Some(cert), Some(offline), Some(user), Some(host), Some(agent)] = fields
    else {
        return Err(PolicyError::Missing);
    };
    if schema != "1" {
        return Err(PolicyError::InvalidValue);
    }
    let cert = number(cert)?;
    let offline = number(offline)?;
    if !matches!(user, "true" | "false")
        || !matches!(host, "true" | "false")
        || !matches!(agent, "true" | "false")
    {
        return Err(PolicyError::InvalidValue);
    }
    if !(60..=1800).contains(&cert)
        || offline > cert
        || user != "true"
        || host != "true"
        || agent != "false"
    {
        return Err(PolicyError::Unsafe);
    }
    Ok(Policy {
        certificate_ttl_seconds: cert,
        offline_ttl_seconds: offline,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_valid() {
        assert_eq!(
            validate(DEFAULT),
            Ok(Policy {
                certificate_ttl_seconds: 900,
                offline_ttl_seconds: 0
            })
        );
    }
    #[test]
    fn duplicate_rejected() {
        assert_eq!(
            validate(&format!("{DEFAULT}schema=1")),
            Err(PolicyError::Duplicate)
        );
    }
    #[test]
    fn unknown_rejected() {
        assert_eq!(
            validate(&format!("{DEFAULT}secret=private")),
            Err(PolicyError::Unknown)
        );
    }
    #[test]
    fn missing_rejected() {
        assert_eq!(validate("schema=1"), Err(PolicyError::Missing));
    }
    #[test]
    fn limits() {
        for value in ["0", "59", "1801", "9999999999"] {
            assert!(validate(&DEFAULT.replace("=900", &format!("={value}"))).is_err());
        }
    }
    #[test]
    fn noncanonical() {
        for value in ["+900", "0900", " 900", "900 ", "9e2", "９００"] {
            assert_eq!(
                validate(&DEFAULT.replace("=900", &format!("={value}"))),
                Err(PolicyError::InvalidValue)
            );
        }
    }
    #[test]
    fn offline_cannot_exceed_cert() {
        assert_eq!(
            validate(&DEFAULT.replace("offline_ttl_seconds=0", "offline_ttl_seconds=901")),
            Err(PolicyError::Unsafe)
        );
    }
    #[test]
    fn cannot_weaken_controls() {
        for (a, b) in [
            ("user_verification=true", "user_verification=false"),
            ("host_verification=true", "host_verification=false"),
            ("agent_forwarding=false", "agent_forwarding=true"),
        ] {
            assert_eq!(validate(&DEFAULT.replace(a, b)), Err(PolicyError::Unsafe));
        }
    }
    #[test]
    fn valid_boundary() {
        assert!(validate(&DEFAULT.replace("=900", "=60").replace("=0", "=60")).is_ok());
        assert!(validate(&DEFAULT.replace("=900", "=1800")).is_ok());
    }
}
