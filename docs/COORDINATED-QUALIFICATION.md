# Coordinated revocation — process interruption qualification

Development-source qualification of the actual TrustLedger coordinated revocation operation, with the TrustAuthority and TrustSync successor publication paths. Each of 20 cases creates new private temporary stores, generates disposable Ed25519 keys, initializes a real empty OpenSSH KRL, initializes authority and ledger, and invokes the actual coordinated revocation in an isolated test child. The parent observes the selected checkpoint, kills only that child with SIGKILL and confirms signal 9 using the existing bounded subprocess harness. Internal observation callbacks are no-ops for production callers. There is no CLI fault switch, new dependency or change to authorization behavior.

| Checkpoint | Observed diagnosis |
| --- | --- |
| Ledger operation marker sync | prior_aligned, ledger blocked |
| Authority operation marker sync | prior_aligned, both blocked |
| Successor marker sync | reconciliation refused |
| Successor anchor publication | reconciliation refused |
| Successor KRL publication | reconciliation refused |
| Successor readback | reconciliation refused |
| Successor marker removal | successor_staged_unrecorded |
| Successor directory sync | successor_staged_unrecorded |
| Ledger stage sync | reconciliation refused |
| Ledger rename | ledger_ahead |
| Ledger directory sync | ledger_ahead |
| Ledger readback | ledger_ahead |
| Authority stage sync | reconciliation refused |
| Authority rename | successor_aligned, both blocked |
| Authority directory sync | successor_aligned, both blocked |
| Authority readback | successor_aligned, both blocked |
| Authority marker removal | successor_aligned, ledger blocked |
| Authority unlock sync | successor_aligned, ledger blocked |
| Ledger marker removal | successor_aligned, unobstructed |
| Ledger unlock sync | successor_aligned, unobstructed |

Tests validate decoded authority and full ledger state, exact version progression, prior head retention, matching successor digest, unchanged prior snapshot, retained marker bytes, stage counts, ordinary status and receipt refusal for marked stores. Incomplete or marked successor snapshots refuse ordinary readers and receipts. Once the successor is complete, TrustProof checks the exact intended additive revocation. RecoveryApprove preparation is accepted only at the three ledger-ahead checkpoints with both markers and no stage obstruction. Preparation is not authorization to repair. The old expected head refuses a stale retry after unlock. No authority-ahead state was observed. Preserve all interruption evidence; do not clear markers or assume a lost response indicates failure.

Run in a reviewed nonroot development checkout: `cargo test --locked --offline --lib coordinated_tests -- --nocapture`. One new matrix contains 20 SIGKILL cases; its ignored helper is invoked by the matrix. The earlier injected ledger publication failure test remains. Regular all-targets CI runs the matrix on both Linux architectures. This qualifies selected process interruption points while the OS remains running, not every low-level syscall or concurrent noncooperating writer, disk fault, host crash, filesystem replay or physical power loss. Snapshot-internal staging boundaries are not all instrumented. No automatic forward repair, external custody, production authorization or rollback resistance.

## ForwardPlan to ForwardCheck transaction evidence

The existing 20-case matrix now retains the genuine ForwardPlan in a separate owner-private test file at the ledger rename observation, before authority activation. For all 11 later checkpoints the parent reads that retained proposal after SIGKILL and passes the same expected heads, snapshot digests and content hashes into ForwardCheck. Four pre-activation or staged cases refuse; five successor-aligned cases with retained markers match but remain obstructed; two fully unlocked cases match unobstructed. The nine earlier checkpoints produce no proposal. The test compares published ledger, authority and successor KRL bytes before and after the check and preserves the retained proposal. Unlike the earlier modeled postcondition fixture, the authority changes and marker removal are performed by the actual coordinated revocation path. These are stronger end-to-end observations within the existing 20 process interruption cases, not 20 additional cases or evidence of authorized repair. The test child derives the new expected head and digest from its own disposable transaction and retains them before activation; this is not a qualified independent external custody service. Evidence is retained outside the four stores, not across physical power loss. Production code and CLI behavior are unchanged.
