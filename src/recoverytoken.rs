//! Single-use recovery review evidence, not a repair execution token.
use crate::{
    fresh,
    freshguard::{self, Error, StoreFormat},
    local::{self, Store},
    recoveryapprove, registry,
};
use std::path::Path;
const FORMAT: StoreFormat = StoreFormat {
    name: "recoverytoken.conf",
    lock: ".recoverytoken-lock",
    stage: ".recoverytoken-stage-",
    marker: b"recoverytoken-operation-v1\n",
};
const INACTIVE: &str = "schema=1\ninactive=true\n";
const MAX_TTL: u64 = 120;
#[derive(Debug, PartialEq, Eq)]
struct Active {
    pin: String,
    boot: String,
    start: u64,
    end: u64,
    message: String,
}
impl Active {
    fn encode(&self) -> String {
        format!(
            "schema=1\npin={}\nboot={}\nstart={}\nend={}\n{}",
            self.pin, self.boot, self.start, self.end, self.message
        )
    }
    fn decode(s: &str) -> Result<Option<Self>, Error> {
        if s == INACTIVE {
            return Ok(None);
        }
        let mut l = s.splitn(6, '\n');
        if l.next() != Some("schema=1") {
            return Err(Error::Store);
        }
        let pin = l
            .next()
            .and_then(|v| v.strip_prefix("pin="))
            .filter(|v| freshguard::hex(v))
            .ok_or(Error::Store)?;
        let boot = l
            .next()
            .and_then(|v| v.strip_prefix("boot="))
            .filter(|v| registry::boot_valid(v))
            .ok_or(Error::Store)?;
        let start = freshguard::number(
            l.next()
                .and_then(|v| v.strip_prefix("start="))
                .ok_or(Error::Store)?,
        )?;
        let end = freshguard::number(
            l.next()
                .and_then(|v| v.strip_prefix("end="))
                .ok_or(Error::Store)?,
        )?;
        let message = l.next().ok_or(Error::Store)?;
        let fields: Vec<_> = message.lines().collect();
        if fields.len() != 6
            || fields[0] != recoveryapprove::TOKEN_NAMESPACE
            || fields[1] != "action=review_forward_activation"
        {
            return Err(Error::Store);
        }
        for (i, p) in [(2, "evidence="), (3, "nonce=")] {
            if !fields[i].strip_prefix(p).is_some_and(freshguard::hex) {
                return Err(Error::Store);
            }
        }
        let issued = freshguard::number(fields[4].strip_prefix("issued=").ok_or(Error::Store)?)?;
        let expires = freshguard::number(fields[5].strip_prefix("expires=").ok_or(Error::Store)?)?;
        let ttl = expires
            .checked_sub(issued)
            .filter(|v| (1..=MAX_TTL).contains(v))
            .ok_or(Error::Store)?;
        if end.checked_sub(start) != Some(ttl * 100) || fields.join("\n") + "\n" != message {
            return Err(Error::Store);
        }
        let a = Self {
            pin: pin.into(),
            boot: boot.into(),
            start,
            end,
            message: message.into(),
        };
        if a.encode() != s {
            return Err(Error::Store);
        }
        Ok(Some(a))
    }
    fn live(&self) -> Result<(), Error> {
        let (boot, t) = registry::clock().map_err(|_| Error::Store)?;
        if boot != self.boot || t < self.start || t >= self.end {
            return Err(Error::Expired);
        }
        Ok(())
    }
    fn nonce(&self) -> Option<&str> {
        self.message.lines().nth(3)?.strip_prefix("nonce=")
    }
}
fn load(s: &Store) -> Result<Option<Active>, Error> {
    Active::decode(&s.read(FORMAT.name)?)
}
pub fn issue(
    path: &Path,
    c: &recoveryapprove::Context<'_>,
    key: &str,
    pin: &str,
    ttl: u64,
) -> Result<String, Error> {
    if !freshguard::hex(pin) || !(1..=MAX_TTL).contains(&ttl) {
        return Err(Error::Input);
    }
    // The signer must not be the nominated revoked key.
    if fresh::key_id(key).map_err(|_| Error::Input)? == pin {
        return Err(Error::Rejected);
    }
    FORMAT.locked(path, |s, exists| {
        if exists {
            load(s)?;
        }
        let nonce = local::random_hex()?;
        let ctx = recoveryapprove::Context {
            nonce: &nonce,
            ..*c
        };
        let (boot, start) = registry::clock().map_err(|_| Error::Store)?;
        let end = start.checked_add(ttl * 100).ok_or(Error::Store)?;
        let message =
            recoveryapprove::prepare_token(&ctx, key, ttl).map_err(|_| Error::Rejected)?;
        let a = Active {
            pin: pin.into(),
            boot,
            start,
            end,
            message,
        };
        a.live()?;
        let encoded = a.encode();
        Active::decode(&encoded)?;
        FORMAT.publish(s, &encoded, exists)?;
        a.live()?;
        Ok(a.message)
    })
}
pub fn verify(path: &Path, c: &recoveryapprove::Context<'_>, input: &str) -> Result<(), Error> {
    if !freshguard::hex(c.nonce) || input.len() > 24576 {
        return Err(Error::Input);
    }
    FORMAT.locked(path, |s, exists| {
        if !exists {
            return Err(Error::Inactive);
        }
        let a = load(s)?.ok_or(Error::Inactive)?;
        if a.nonce() != Some(c.nonce) {
            return Err(Error::Context);
        }
        FORMAT.publish(s, INACTIVE, true)?;
        a.live()?;
        recoveryapprove::verify_token(c, &a.pin, input, &a.message).map_err(|_| Error::Rejected)?;
        a.live()
    })
}
pub(crate) fn diagnostic_record(s: &Store) -> bool {
    load(s).is_ok()
}
