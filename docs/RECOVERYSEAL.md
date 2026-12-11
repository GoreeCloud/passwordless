# RecoverySeal — detached signed journal checkpoints

`gc-passwordless [--json] recover seal-prepare DIR CONTEXT` prepares a canonical three-line LF-terminated statement for external signing. DIR is an existing quiescent absolute owner-private RecoveryToken directory; CONTEXT is an independently chosen 64 lowercase hex archive identifier. Only nonempty canonical journals with no active challenge, pending outcome, unknown files or operation markers qualify. Legacy and empty records are refused. Uses the exact RecoveryGuard receipt framing and repeated descriptor-anchored inventory and content checks; does not acquire a lock or write the journal.

```text
goreecloud-passwordless-recoveryseal-v1
context=CONTEXT
receipt=RECOVERYTOKEN_SHA256_RECEIPT
```

Sign the exact statement externally with an independently approved bare Ed25519 key in SSHSIG namespace `goreecloud-passwordless-recoveryseal-v1`. Retain statement, signature, expected context, signer pin (`fresh key-id`) and snapshot independently of the live store. `gc-passwordless recover seal-verify DIR CONTEXT SIGNER_PIN` reads public key line, three exact statement lines and LF-terminated SSHSIG armor. Checks the independent pin, exact expected context and receipt, signature and repeated receipt after verification. Exit 0 means the observed completed journal matches the signed statement; exit 2 means refusal. JSON reports exact receipt and signature verification, but freshness_verified=false, outcome_provenance_verified=false, repair_authorized=false, authorized=false. No private signing key ingestion or automatic signing. No timestamp or expiry: this is archival evidence, not a session credential.

A signed seal does not prove that journal outcomes are genuine, that the signer is enrolled or approved by Identity, or that a sealed snapshot is the latest. A valid older seal can verify against restored identical bytes. Protect the latest expected seal independently; do not use an arbitrary seal supplied with untrusted storage as a freshness anchor. Identical copies can verify by design. An attacker controlling the signer or independent evidence can undermine assurance. Use existing `recover journal-review` to compare progression from an independently retained prior receipt; a compatible suffix alone is not authenticated. Neither command authorizes repair or restoration. Read access times and temporary public signature scratch files may change. Sequential observations are not an atomic snapshot; quiesce writers. No actual disk fault/power-loss qualification, protected key custody, global freshness, production authorization or rollback resistance.

[RecoveryAnchor](RECOVERYANCHOR.md) extends detached seals with signed forward links, using an independently retained prior receipt. Retain the accepted next receipt separately; no automatic promotion or rollback resistance.

Shared SSHSIG armor validation requires LF-only nonempty Base64 lines, complete quartets, terminal-only canonical padding and zero unused bits. These checks precede OpenSSH signature verification and do not establish authenticity on their own. Mixed line endings and noncanonical encodings refuse without changing journal contents.
