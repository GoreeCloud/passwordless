//! Bounded read-only recovery inspection. No repair or authority decisions.
use crate::{
    anchorvault, authority, freshguard, ledger, local::Store, policy, policyvault, recoverytoken,
    registry, trust,
};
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
    RecoveryToken,
    AnchorVault,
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
            "recoverytoken" => Some(Self::RecoveryToken),
            "anchorvault" => Some(Self::AnchorVault),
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
            Self::RecoveryToken => "recoverytoken",
            Self::AnchorVault => "anchorvault",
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
        Kind::AnchorVault => match n {
            "anchorvault.conf" => Published,
            ".anchorvault-lock" => Marker,
            _ if pref(n, ".anchorvault-stage-") => Stage,
            _ => Unknown,
        },
        Kind::RecoveryToken => match n {
            "recoverytoken.conf" => Published,
            ".recoverytoken-lock" => Marker,
            _ if pref(n, ".recoverytoken-stage-") => Stage,
            _ => Unknown,
        },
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
            Kind::RecoveryToken => recoverytoken::diagnostic_record(s),
            Kind::AnchorVault => anchorvault::diagnostic_record(s),
        };
        if valid {
            r.valid += 1;
        } else {
            r.invalid += 1;
        }
    }
    r.complete = match kind {
        Kind::Policy
        | Kind::Authority
        | Kind::Ledger
        | Kind::FreshGuard
        | Kind::RecoveryToken
        | Kind::AnchorVault => r.published == 1,
        Kind::Registry => r.published <= 32,
        Kind::Trust => r.published == 2,
    };
    r.changed = scan(s, kind)? != before;
    Ok(r)
}

fn receipt_frame(kind: Kind) -> Vec<u8> {
    let mut frame = b"goreecloud-passwordless-recovery-receipt-v1\0".to_vec();
    frame.extend_from_slice(kind.label().as_bytes());
    frame.push(0);
    frame
}
fn append_receipt_entry(frame: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    frame.extend_from_slice(&(name.len() as u64).to_be_bytes());
    frame.extend_from_slice(name.as_bytes());
    frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    frame.extend_from_slice(bytes);
}
fn digest(s: &Store, kind: Kind, entries: &[Entry]) -> io::Result<String> {
    let mut frame = receipt_frame(kind);
    for e in entries {
        if e.class != Class::Published || !e.safe {
            return Err(io::Error::other("obstructed store"));
        }
        let name = e
            .name
            .to_str()
            .ok_or_else(|| io::Error::other("invalid name"))?;
        let bytes = s.read_bytes(name, 65536)?;
        append_receipt_entry(&mut frame, name, &bytes);
    }
    hash_frame(&frame)
}
fn hash_frame(frame: &[u8]) -> io::Result<String> {
    let result = trust::run(trust::command("/usr/bin/sha256sum"), frame)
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

fn journal_snapshot(s: &Store) -> io::Result<(String, String, Vec<Entry>)> {
    let kind = Kind::RecoveryToken;
    let before = scan(s, kind)?;
    if inspect_store(s, kind)?.status() != "no_observed_obstruction" || scan(s, kind)? != before {
        return Err(refused());
    }
    let bytes = s.read_bytes("recoverytoken.conf", 65536)?;
    let mut frame = receipt_frame(kind);
    append_receipt_entry(&mut frame, "recoverytoken.conf", &bytes);
    let pin = hash_frame(&frame)?;
    if digest(s, kind, &before)? != pin || scan(s, kind)? != before {
        return Err(refused());
    }
    Ok((
        String::from_utf8(bytes).map_err(|_| refused())?,
        pin,
        before,
    ))
}
pub(crate) fn seal_receipt(path: &Path) -> io::Result<String> {
    let s = Store::open(path)?;
    let (bytes, pin, entries) = journal_snapshot(&s)?;
    if !recoverytoken::sealable(&bytes).map_err(|_| refused())?
        || digest(&s, Kind::RecoveryToken, &entries)? != pin
        || scan(&s, Kind::RecoveryToken)? != entries
    {
        return Err(refused());
    }
    Ok(pin)
}
// Validate both exact observations in one descriptor-anchored comparison.
// A completed canonical journal can only advance by appending lifecycles.
pub(crate) fn anchor_successor(prior: &Path, current: &Path, expected: &str) -> io::Result<String> {
    if !hex(expected) {
        return Err(refused());
    }
    let a = Store::open(prior)?;
    let b = Store::open(current)?;
    if a.identity()? == b.identity()? {
        return Err(refused());
    }
    let (old, pin, ae) = journal_snapshot(&a)?;
    let (new, next, be) = journal_snapshot(&b)?;
    if pin != expected
        || next == pin
        || !recoverytoken::sealable(&old).map_err(|_| refused())?
        || !recoverytoken::sealable(&new).map_err(|_| refused())?
        || !recoverytoken::compatible_progression(&old, &new).map_err(|_| refused())?
    {
        return Err(refused());
    }
    if digest(&a, Kind::RecoveryToken, &ae)? != pin
        || digest(&b, Kind::RecoveryToken, &be)? != next
        || scan(&a, Kind::RecoveryToken)? != ae
        || scan(&b, Kind::RecoveryToken)? != be
    {
        return Err(refused());
    }
    Ok(next)
}
pub fn journal_review(prior: &Path, current: &Path, expected: &str) -> io::Result<bool> {
    if !hex(expected) {
        return Err(refused());
    }
    let a = Store::open(prior)?;
    let b = Store::open(current)?;
    if a.identity()? == b.identity()? {
        return Err(refused());
    }
    let (old, pin, a_entries) = journal_snapshot(&a)?;
    if pin != expected {
        return Err(refused());
    }
    let (new, new_pin, b_entries) = journal_snapshot(&b)?;
    let compatible = recoverytoken::compatible_progression(&old, &new).map_err(|_| refused())?;
    if digest(&a, Kind::RecoveryToken, &a_entries)? != pin
        || digest(&b, Kind::RecoveryToken, &b_entries)? != new_pin
        || scan(&a, Kind::RecoveryToken)? != a_entries
        || scan(&b, Kind::RecoveryToken)? != b_entries
    {
        return Err(refused());
    }
    Ok(compatible)
}

// Cross-store diagnosis observes published evidence without acquiring or
// removing transaction markers. Only the exact expected marker names may
// be present in authority/ledger; partial staging is refused.
struct Observed {
    store: Store,
    kind: Kind,
    before: Vec<Entry>,
    published: Vec<Entry>,
    hash: String,
}
fn refused() -> io::Error {
    io::Error::other("reconciliation refused")
}
impl Observed {
    fn open(path: &Path, kind: Kind, empty_ok: bool) -> io::Result<Self> {
        let store = Store::open(path)?;
        let before = scan(&store, kind)?;
        let published: Vec<_> = before
            .iter()
            .filter(|e| e.class == Class::Published)
            .cloned()
            .collect();
        let count = if kind == Kind::Trust { 2 } else { 1 };
        if before.iter().any(|e| {
            !e.safe
                || e.class == Class::Stage
                || e.class == Class::Unknown
                || (kind == Kind::Trust && e.class != Class::Published)
        }) || (published.len() != count && !(empty_ok && before.is_empty()))
        {
            return Err(refused());
        }
        let hash = digest(&store, kind, &published)?;
        Ok(Self {
            store,
            kind,
            before,
            published,
            hash,
        })
    }
    fn markers(&self) -> usize {
        self.before.len() - self.published.len()
    }
    fn stable(&self) -> io::Result<bool> {
        Ok(scan(&self.store, self.kind)? == self.before
            && digest(&self.store, self.kind, &self.published)? == self.hash
            && scan(&self.store, self.kind)? == self.before)
    }
}
#[derive(Debug)]
pub struct Reconciliation {
    pub status: &'static str,
    pub authority_marker: bool,
    pub ledger_marker: bool,
    pub successor_present: bool,
    pub prior_head_matched: bool,
}
impl Reconciliation {
    pub fn unobstructed(&self) -> bool {
        matches!(self.status, "prior_aligned" | "successor_aligned")
            && !self.authority_marker
            && !self.ledger_marker
    }
}
fn matches_entry(e: &ledger::Entry, r: &trust::Revision) -> bool {
    e.version == r.version && e.snapshot == r.digest
}
fn matches_authority(a: &authority::State, r: &trust::Revision) -> bool {
    a.version == r.version && a.digest == r.digest
}
pub fn reconcile(
    ledger_path: &Path,
    authority_path: &Path,
    old_path: &Path,
    new_path: &Path,
    head: &str,
) -> io::Result<Reconciliation> {
    reconcile_inner(
        ledger_path,
        authority_path,
        old_path,
        new_path,
        head,
        None,
        None,
    )
    .map(|(r, _)| r)
}
/// A read-only proposal for the exact supported forward-activation state.
pub struct ForwardContext<'a> {
    pub ledger: &'a Path,
    pub authority: &'a Path,
    pub old: &'a Path,
    pub new: &'a Path,
    pub prior_head: &'a str,
    pub next_head: &'a str,
    pub old_digest: &'a str,
    pub new_digest: &'a str,
}
pub struct ForwardPlan {
    pub evidence: String,
    pub next_head: String,
    pub target_version: u64,
    pub current_authority_sha256: String,
    pub target_authority_sha256: String,
    pub ledger_receipt: String,
    pub old_receipt: String,
    pub new_receipt: String,
}
pub fn forward_plan(c: &ForwardContext<'_>, key: &str) -> io::Result<ForwardPlan> {
    if !hex(c.next_head) {
        return Err(refused());
    }
    let (_, plan) = reconcile_inner(
        c.ledger,
        c.authority,
        c.old,
        c.new,
        c.prior_head,
        Some(&ApprovalEvidence {
            old_digest: c.old_digest,
            new_digest: c.new_digest,
            key,
            reviewer: None,
            plan: true,
        }),
        None,
    )?;
    let plan = plan.ok_or_else(refused)?;
    if plan.next_head != c.next_head {
        return Err(refused());
    }
    Ok(plan)
}
/// Exact postconditions retained independently from the earlier proposal.
pub struct ForwardExpected<'a> {
    pub target_authority_sha256: &'a str,
    pub ledger_receipt: &'a str,
    pub old_receipt: &'a str,
    pub new_receipt: &'a str,
}
struct Postcondition<'a> {
    context: &'a ForwardContext<'a>,
    expected: &'a ForwardExpected<'a>,
    key: &'a str,
}
pub fn forward_check(
    c: &ForwardContext<'_>,
    expected: &ForwardExpected<'_>,
    key: &str,
) -> io::Result<Reconciliation> {
    if ![
        c.prior_head,
        c.next_head,
        c.old_digest,
        c.new_digest,
        expected.target_authority_sha256,
        expected.ledger_receipt,
        expected.old_receipt,
        expected.new_receipt,
    ]
    .iter()
    .all(|v| hex(v))
    {
        return Err(refused());
    }
    let (r, _) = reconcile_inner(
        c.ledger,
        c.authority,
        c.old,
        c.new,
        c.prior_head,
        None,
        Some(&Postcondition {
            context: c,
            expected,
            key,
        }),
    )?;
    Ok(r)
}
pub(crate) struct ApprovalEvidence<'a> {
    pub old_digest: &'a str,
    pub new_digest: &'a str,
    pub key: &'a str,
    pub reviewer: Option<&'a str>,
    pub plan: bool,
}
pub(crate) fn approval_evidence(
    ledger_path: &Path,
    authority_path: &Path,
    old_path: &Path,
    new_path: &Path,
    head: &str,
    evidence: &ApprovalEvidence<'_>,
) -> io::Result<String> {
    reconcile_inner(
        ledger_path,
        authority_path,
        old_path,
        new_path,
        head,
        Some(evidence),
        None,
    )?
    .1
    .map(|p| p.evidence)
    .ok_or_else(refused)
}
fn reconcile_inner(
    ledger_path: &Path,
    authority_path: &Path,
    old_path: &Path,
    new_path: &Path,
    head: &str,
    evidence: Option<&ApprovalEvidence<'_>>,
    post: Option<&Postcondition<'_>>,
) -> io::Result<(Reconciliation, Option<ForwardPlan>)> {
    if !hex(head) {
        return Err(refused());
    }
    let l = Observed::open(ledger_path, Kind::Ledger, false)?;
    let a = Observed::open(authority_path, Kind::Authority, false)?;
    let old = Observed::open(old_path, Kind::Trust, false)?;
    let new = Observed::open(new_path, Kind::Trust, true)?;
    let all = [&l, &a, &old, &new];
    let mut identities = Vec::new();
    for o in all {
        let id = o.store.identity()?;
        if identities.contains(&id) {
            return Err(refused());
        }
        identities.push(id);
    }
    let auth = authority::load(&a.store).map_err(|_| refused())?;
    let (id, last, previous) = ledger::recovery_tail(&l.store).map_err(|_| refused())?;
    let prior = trust::revision_store(&old.store, &auth.principal).map_err(|_| refused())?;
    let candidate = if new.published.is_empty() {
        None
    } else {
        if trust::load_anchor(&old.store).map_err(|_| refused())?
            != trust::load_anchor(&new.store).map_err(|_| refused())?
        {
            return Err(refused());
        }
        let r = trust::revision_store(&new.store, &auth.principal).map_err(|_| refused())?;
        if prior.version.checked_add(1) != Some(r.version) || prior.digest == r.digest {
            return Err(refused());
        }
        Some(r)
    };
    let prior_head_matched = id == auth.id
        && (last.hash == head && matches_entry(&last, &prior)
            || previous
                .as_ref()
                .is_some_and(|e| e.hash == head && matches_entry(e, &prior)));
    let ledger_old = id == auth.id && last.hash == head && matches_entry(&last, &prior);
    let ledger_new = id == auth.id
        && prior_head_matched
        && candidate.as_ref().is_some_and(|r| matches_entry(&last, r))
        && previous
            .as_ref()
            .is_some_and(|e| e.hash == head && matches_entry(e, &prior));
    let auth_old = matches_authority(&auth, &prior);
    let auth_new = candidate
        .as_ref()
        .is_some_and(|r| matches_authority(&auth, r));
    let status = match (
        ledger_old,
        ledger_new,
        auth_old,
        auth_new,
        candidate.is_some(),
    ) {
        (true, false, true, false, false) => "prior_aligned",
        (true, false, true, false, true) => "successor_staged_unrecorded",
        (false, true, true, false, true) => "ledger_ahead",
        (true, false, false, true, true) => "authority_ahead",
        (false, true, false, true, true) => "successor_aligned",
        _ => "context_mismatch",
    };
    if let Some(p) = post {
        let c = p.context;
        let e = p.expected;
        let next = candidate.as_ref().ok_or_else(refused)?;
        // Authority-only marker is not a supported publication order.
        if status != "successor_aligned"
            || !prior_head_matched
            || (a.markers() != 0 && l.markers() == 0)
            || last.hash != c.next_head
            || prior.digest != c.old_digest
            || next.digest != c.new_digest
            || l.hash != e.ledger_receipt
            || old.hash != e.old_receipt
            || new.hash != e.new_receipt
            || hash_frame(auth.encode().as_bytes())? != e.target_authority_sha256
        {
            return Err(refused());
        }
        let key = trust::subject_key(p.key).map_err(|_| refused())?;
        trust::prove_store(
            &old.store,
            &new.store,
            &auth.principal,
            c.old_digest,
            c.new_digest,
            &key,
            None,
        )
        .map_err(|_| refused())?;
    }
    let binding = if let Some(e) = evidence {
        if status != "ledger_ahead" || a.markers() != 1 || l.markers() != 1 || !prior_head_matched {
            return Err(refused());
        }
        let next = candidate.as_ref().ok_or_else(refused)?;
        if prior.digest != e.old_digest || next.digest != e.new_digest {
            return Err(refused());
        }
        let key = trust::subject_key(e.key).map_err(|_| refused())?;
        trust::prove_store(
            &old.store,
            &new.store,
            &auth.principal,
            e.old_digest,
            e.new_digest,
            &key,
            e.reviewer,
        )
        .map_err(|_| refused())?;
        let pin = crate::fresh::subject_id(&key).map_err(|_| refused())?;
        let mut frame=format!("goreecloud-passwordless-recovery-evidence-v1\nauthority={}\nprior_head={head}\nnext_head={}\nold={}\nnew={}\nrevoked={pin}\n",auth.id,last.hash,prior.digest,next.digest);
        for o in all {
            let (dev, ino) = o.store.identity()?;
            frame.push_str(&format!("{}={}:{}:{}\n", o.kind.label(), dev, ino, o.hash));
            for marker in o.before.iter().filter(|e| e.class == Class::Marker) {
                for v in marker.stamp {
                    frame.push_str(&format!("{v}\n"));
                }
            }
        }
        let evidence = hash_frame(frame.as_bytes())?;
        let target = authority::State {
            id: auth.id.clone(),
            principal: auth.principal.clone(),
            digest: next.digest.clone(),
            version: next.version,
        };
        Some(ForwardPlan {
            evidence,
            next_head: last.hash.clone(),
            target_version: next.version,
            current_authority_sha256: if e.plan {
                hash_frame(auth.encode().as_bytes())?
            } else {
                String::new()
            },
            target_authority_sha256: if e.plan {
                hash_frame(target.encode().as_bytes())?
            } else {
                String::new()
            },
            ledger_receipt: l.hash.clone(),
            old_receipt: old.hash.clone(),
            new_receipt: new.hash.clone(),
        })
    } else {
        None
    };
    for o in all {
        if !o.stable()? {
            return Err(refused());
        }
    }
    Ok((
        Reconciliation {
            status,
            authority_marker: a.markers() != 0,
            ledger_marker: l.markers() != 0,
            successor_present: candidate.is_some(),
            prior_head_matched,
        },
        binding,
    ))
}
