# TrustLedger — hash-linked local trust observations

TrustLedger records explicit observations of the active owner-local TrustAuthority and matching nominated snapshot. It is not the authority or a complete event journal. Each entry records the KRL version, exact snapshot digest, previous entry digest, and its SHA-256 entry hash. The first previous digest is 64 zeroes. The authority ID is fixed for the ledger. Hashing uses fixed installed `/usr/bin/sha256sum` over the exact ASCII frame below (each line ends in LF):

```text
goreecloud-passwordless-trust-ledger-v1
authority=AUTHORITY_ID
version=KRL_VERSION
snapshot=SNAPSHOT_SHA256
previous=PREVIOUS_HASH
```

`gc-passwordless ledger init DIR AUTH SNAP` initializes an existing empty owner-local 0700 directory; `ledger append DIR AUTH SNAP EXPECTED_HEAD` appends only a matching authority, currently active snapshot, exactly next KRL version, changed snapshot digest and expected current ledger head. Initial observation can start at any existing version. A skipped revision is refused rather than inventing a missing entry. `ledger status DIR` validates the complete chain; `ledger verify DIR EXPECTED_HEAD` validates it and compares the exact head with independently retained evidence. Human output is authority ID, head, version, entry count, each on a separate line; JSON is supported. Exit 2 is refusal or mismatch. History is bounded to 64 entries without automatic pruning or rollover.

The ledger lock is held before acquiring the authority lock, which spans snapshot validation and ledger publication; cooperating authority advancement cannot interleave. Authority operations do not acquire the ledger lock. All stores are separate, explicit absolute directories. Publication uses 0600 staging, sync, atomic replacement and complete readback. An indeterminate write or invalid history retains the ledger marker for independent inspection; normal conflicts release it. Read commands briefly acquire the ledger lock. RecoveryGuard supports `ledger` as a fifth store kind, including read-only inspection and exact-content receipts. Do not remove a marker or restore a prior ledger based on these diagnostics.

The chain detects changed entries without recomputed hashes and can detect truncation or rewriting when the expected head is independently protected. It is unsigned, not a timestamp, does not prove freshness or prevent same-UID rewriting, rollback, or authority replacement. No automatic capture: authority advancement and observation are separate transactions; missed observations may leave a gap that cannot be appended, and a ledger update may succeed even if subsequent lock cleanup fails. Do not treat a valid chain as proof of all revocations, production authorization or permission to restore old trust. No key custody, distribution, or production change. Tests use disposable stores and keys; actual power-loss behavior remains unqualified.

## Coordinated revocation (development)

`gc-passwordless [--json] ledger revoke DIR AUTH OLD NEW HEAD DIGEST` reads exactly one bare Ed25519 or P-256 public key from stdin. The existing ledger and authority must agree on the authority ID, current snapshot digest and version; HEAD and DIGEST must match the independently retained expected values. NEW must be a separate existing empty private directory. The command refuses a full 64-entry ledger before staging. With ledger and authority locks held in that order, it validates both current records, stages the additive KRL successor, appends and reads back the ledger entry, then publishes and reads back the active authority record. The previous snapshot is preserved. On success the normal ledger summary returns the new head and version. Keep the new head independently. The ordinary `authority revoke` and `ledger append` commands remain separate legacy operations and can still leave a gap if used independently; use the coordinated command for this workflow. No CA rotation or revocation removal.

This is a fail-closed coordinated publication, not an atomic filesystem transaction spanning multiple directories. A failure after staging may leave an unused successor; a failure after ledger publication and before authority publication can leave the ledger ahead. Indeterminate publication errors retain both operation markers, blocking cooperating authority and ledger commands. A final lock-removal or sync error may leave an indeterminate outcome. Never automatically clear markers or restore a prior authority, ledger or KRL. Inspect all three stores with RecoveryGuard, preserve records, independently compare retained evidence, and obtain reviewed recovery authorization. The simulated post-ledger-publication error test confirms both markers survive and the prior authority bytes remain unchanged; this is not a real power-loss or disk fault test. The current owner, OS and filesystem remain trusted. No global freshness, rollback resistance, access authorization or production changes.

See RecoveryGuard coordinated reconciliation for read-only diagnosis of authority/ledger/snapshot relationships after interrupted trust updates.

## GoreeCloud signature capability — Trust Continuity

    gc-passwordless --json ledger continuity DIR AUTH SNAP AUTHORITY_ID PRIOR_HEAD CURRENT_HEAD

Compare three independently retained exact lowercase SHA-256 pins: authority
identity, prior ledger head, and nominated current ledger head. The complete
bounded canonical ledger must validate, contain the prior head strictly
before its current tail, and show exact consecutive version progression.
The active authority and nominated snapshot must match the tail while both
existing operation locks are held in ledger-before-authority order. Repeat
ledger readback under both locks. JSON reports only versions, entry counts
and explicit assurance flags, not raw checkpoint pins or paths. No trust
record is modified; the existing transient lock markers and public
verification scratch behavior still apply. Refusal exits 2.

This is an independently pinned **local observation**, not signed trust
distribution, a complete revocation history, freshness, proof of every
intermediate KRL's semantics, or global rollback resistance. A stale pair
and restored matching stores can still pass. Retain pins through an
independent authorized custody domain; do not derive them solely from the
candidate ledger. No repair, activation, key enrollment or access grant.
Identity, Vault, Mesh, Open Sync, UI, Wardveil and GoreeShield integrations
remain required-unqualified. Actual live authority qualification is separate
from the disposable fixture tests.
