# RecoveryApprove — signed forward-recovery review evidence

Development-only review evidence for the specific ledger-ahead condition with both known operation markers retained. It does not authorize or perform a repair. Use four distinct existing owner-private directories with cooperating writers quiesced, independently retained prior ledger head and old/new snapshot digests, independently nominated revoked bare Ed25519 or P-256 public key, and separately approved approver public-key digest (`fresh key-id`). Independent approval custody and separation of roles are prerequisites, not enforced identity claims.

`gc-passwordless recover prepare LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST NONCE TTL` reads the nominated public key on stdin, requires a caller-selected 64 lowercase hex nonce and TTL 1–120 seconds, and returns an unsigned six-line statement (each line LF terminated):

```text
goreecloud-passwordless-recoveryapprove-v1
action=review_forward_activation
evidence=EVIDENCE_SHA256
nonce=NONCE
issued=UNIX_SECONDS
expires=UNIX_SECONDS
```

The evidence is computed from the same descriptor-anchored reconciliation observations and restricted TrustProof explicit-key exact-addition verifier. It requires a valid prior head, ledger-ahead state with both markers, and matching expected prior and candidate digests. Its domain-separated SHA-256 frame binds authority ID, prior and candidate ledger heads, snapshot digests, nominated key digest, ordered four published-content receipts, directory device/inode identities and observed marker metadata stamps. Marker contents are not read. Metadata changes or relocation to different directory identities can invalidate the evidence. This is a local opaque comparison digest, not a portable recovery format or trusted timestamp.

`gc-passwordless recover verify LEDGER AUTH OLD NEW PRIOR_HEAD OLD_DIGEST NEW_DIGEST NONCE APPROVER_PIN` reads the nominated key line, approver public key line, six exact statement lines and LF-terminated SSHSIG armor. The external approved signer signs the exact prepared statement in namespace `goreecloud-passwordless-recoveryapprove-v1`. Verification checks the independently supplied approver pin, caller nonce, exact statement, 1–120 second wall-clock window and current evidence before and after signature verification. Exit 0 means signed review evidence verified; exit 2 means refusal. JSON explicitly reports repair_authorized=false, authorized=false and nonce_consumed=false. No private key ingestion, automatic signing or mutation of the four stores. The same review may verify again during its window; no durable replay prevention or execution token.

Preserve both operation markers and all published records. Do not interpret signature validity as identity enrollment, separation of duties, authority to execute, proof of marker liveness, or permission to restore old state. Local wall clock, filesystem and independent retained evidence are trusted. Sequential observations do not establish an atomic cross-store snapshot and cannot exclude transient or same-UID changes. Read access times and temporary public scratch files may change. No general KRL proof, power-loss qualification, production authorization, distributed freshness or rollback resistance. Tests use disposable keys and reconstructed ledger-ahead fixtures; existing injected failure tests still cover the actual publication boundary.

RecoveryToken adds single-use review challenges, not an execution token. See [RECOVERYTOKEN.md](RECOVERYTOKEN.md).

Reviewer verification rejects candidate explicit-key KRL members and the current CA key; see [RECOVERYJOURNAL.md](RECOVERYJOURNAL.md).
