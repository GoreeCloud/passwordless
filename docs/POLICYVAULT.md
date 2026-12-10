# PolicyVault — bounded owner-local policy revisions

PolicyVault is a development-only policy history, not an identity or authorization authority. It reuses the existing strict policy validator and canonical six-field policy format, Linux owner-private store, atomic publication, and PassSigner policy loader.

## Commands
- `gc-passwordless vault init DIR`: initialize a new empty, existing absolute directory (owner-only 0700) with a policy from stdin.
- `gc-passwordless vault status DIR`: current random 256-bit revision ID and canonical policy.
- `gc-passwordless vault update DIR EXPECTED_REVISION`: accept a new valid policy on stdin only if the expected revision is current and at least one TTL is reduced without increasing either TTL.
- `gc-passwordless vault history DIR`: ordered history, oldest first. JSON outputs revision IDs and TTL values. All mandatory boolean controls remain fixed by validation.
- `gc-passwordless policy show DIR` and `signer fixture DIR PRINCIPAL TTL` accept either a legacy policy.conf store or a PolicyVault store.

Revision IDs are random opaque conflict tokens, not content hashes or signatures. The history is bounded to 64 revisions, never automatically pruned. A no-op, stale token, invalid policy, increase in certificate/offline TTL or exhausted capacity is rejected without changing history. Relaxation, migration of a legacy store, history compaction and rollback are not implemented. A new store must not be treated as a continuation of an existing authority. No automatic import or destructive conversion.

## Publication and recovery
The vault contains one canonical owner-only 0600 file, policy-vault.conf, with all revisions in order. Each read validates the whole history, including unique revision IDs and strictly tightening changes. All new-binary policy readers/writers use an exclusive durable local marker (.policy-lock); even a read briefly writes a marker. Legacy and revisioned initialization serialize and cannot coexist in a healthy store. Update stages, syncs and atomically replaces the entire history, then verifies readback before clearing the pending marker. Legacy create-only publication uses a pending marker too. Unknown files, mixed formats, retained markers, unsafe file ownership/mode/link counts and corrupted history fail closed. A failed operation may leave markers or a staged file; preserve evidence and inspect independently. No automated recovery or qualified power-loss guarantee. Do not use older binaries to access a store while a new binary operates: old readers do not honor the new lock. Older binaries cannot read the vault file. Never restore a weaker historical policy to resume operation.

PassSigner reads the active policy and rechecks it before returning fixture certificates. It does not hold the policy lock across signing; a concurrent policy change can cause a failed issue, and issuance is not globally serialized with updates. Already-issued certificates are not revoked by policy changes. No production signing, identity binding, tamper-evident history, rollback resistance, distributed sync or authoritative authorization. The trusted OS/filesystem and cooperating owner processes remain the boundary.

## Validation
Tests cover history, stale revision, no-op, monotonic tightening, capacity, concurrent update and initialization, compatibility of current readers, malformed history, interrupted markers, unsafe files and actual fixture issuance under tightened ceilings. Existing legacy policy stores remain readable under the current binary without conversion. No production configuration, existing user credentials or trust records changed.
