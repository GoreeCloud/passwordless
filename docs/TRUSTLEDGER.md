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
