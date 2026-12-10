# TrustFresh — signed local checkpoint evidence

TrustFresh prepares and verifies time-bounded statements about the current owner-selected TrustAuthority, matching trust snapshot and matching TrustLedger head. It uses the existing ledger-before-authority lock order and holds both locks through preparation or verification. An obsolete snapshot or ledger that has not observed the active revision is refused. No production trust authority, key generation or private-key ingestion is introduced.

## Interface

- `gc-passwordless fresh key-id`: read one bare Ed25519 public key from stdin and return SHA-256 of the existing canonical public-key representation (algorithm, canonical base64, LF, without comment). Independently retain the digest of an approved checkpoint signing key. A key digest is not enrollment or identity proof.
- `gc-passwordless fresh prepare LEDGER AUTH SNAP HEAD NONCE TTL`: explicitly nominate the existing separate owner-private stores, independently retained current ledger head, a caller-selected 64-lowercase-hex nonce and TTL in seconds (1–300). Return an unsigned canonical statement; JSON includes its escaped exact message and namespace. The caller should generate a new unpredictable nonce for each independent check and retain the expected context.
- `gc-passwordless fresh verify LEDGER AUTH SNAP HEAD NONCE KEY_DIGEST`: read the public key line, exactly eight statement lines, then complete LF-terminated SSHSIG armor from stdin. Verify using the pinned key digest, expected head and nonce, current active local authority and ledger, restricted time interval and the dedicated SSHSIG namespace. Exit 0 only on verified local checkpoint; exit 2 on refusal. JSON reports signature, time-window and active-revision match, nonce_consumed=false, revocation_freshness_verified=false, authorized=false.

Canonical statement (LF after every line):

```text
goreecloud-passwordless-trustfresh-v1
authority=AUTHORITY_ID
version=KRL_VERSION
snapshot=SNAPSHOT_SHA256
head=LEDGER_HEAD
nonce=NONCE
issued=UNIX_SECONDS
expires=UNIX_SECONDS
```

External approved signers must sign the exact prepared bytes in SSHSIG namespace `goreecloud-passwordless-trustfresh-v1`. Tests use OpenSSH and disposable software Ed25519 keys; no production key is used. The private signing key remains outside the application. The verifier requires the signature and key digest to match, and the message to exactly equal the reconstructed local context. It rejects future issuance, expired intervals, zero/negative intervals and TTL above 300s, checking wall-clock time before and after signature verification and rejecting observed regression. Clock correctness, independent pin/head/nonce custody, trusted OS/filesystem and installed OpenSSH/coreutils are prerequisites. The key-ID format is a project digest, not the OpenSSH fingerprint display format.

## Boundaries

A verified signature and time window are not proof of current global revocations, a trusted timestamp, actual identity, or access authorization. The verifier does not retain or consume nonces; the same signed statement can verify repeatedly during its validity interval with the same caller context. A signer may sign false timestamps, and a compromised local clock or independently retained evidence undermines assurance. The ledger and authority are local, not a distributed authority. No automatic signing service, trusted time source, signed trust distribution, global revocation freshness, rollback protection, or managed access integration. Locks are temporary store mutations, not pure read-only inspection; interrupted locks require owner review. Public signature-verification scratch files are temporary. Do not use these development commands as production authorization gates.
