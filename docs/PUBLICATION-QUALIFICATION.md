# Shared publication — process interruption qualification

This development qualification exercises the actual shared `StoreFormat` publication/locking code used by FreshGuard, RecoveryToken/RecoveryJournal and AnchorVault. No production fault switch, new CLI command, dependency, key or live trust mutation. Private boundary callbacks have no-op production callers; only the Rust test harness can select a fault point. The fixture uses canonical synthetic AnchorVault records in new random owner-private temporary directories and a separate test process. The parent waits for the exact boundary acknowledgment (bounded ten seconds), sends SIGKILL to that child only, verifies signal 9, then inspects the resulting directory using the actual RecoveryGuard and AnchorVault readers. The ignored helper test is invoked explicitly by the two matrix tests, not counted as another passed test. No system-wide process termination or host restart.

| Boundary after successful operation | Create-only observed state | Replacement observed state |
| --- | --- | --- |
| Marker file and directory sync | Marker; no record | Marker; previous record |
| Stage file sync | Marker and stage; no record | Marker and stage; previous record |
| Hard-link publication | Marker, stage and published link; unsafe link counts | Not applicable |
| Stage unlink | Marker and new complete record | Not applicable |
| Atomic rename | Not applicable | Marker and new complete record |
| Directory sync | Marker and new complete record | Marker and new complete record |
| Exact readback | Marker and new complete record | Marker and new complete record |
| Marker unlink, before final directory sync | New complete record; no marker | New complete record; no marker |
| Final directory sync | New complete record; no marker | New complete record; no marker |

For each marker-retaining boundary, ordinary AnchorVault status and recovery receipt generation must refuse, RecoveryGuard must report an obstruction, and marker bytes must remain intact. At the hard-link boundary both links must be classified unsafe. After marker removal, the exact expected complete record must be readable and receipt generation must succeed. Both tests verify expected stage counts and exact published bytes. The two matrices comprise 15 separate SIGKILL subprocess cases (eight create-only, seven replacement). Failure to observe the boundary or verify SIGKILL fails the test. Disposable data is cleaned only after the observations. Run `cargo test --locked --offline --lib publication_tests -- --nocapture` as an ordinary nonroot Linux developer; the regular all-targets CI suite also runs both matrices on AMD64 and ARM64.

## Assurance boundaries

This is real abrupt process termination while the kernel, filesystem and device remain running. Observations before directory sync can reflect live kernel state. It is NOT host crash, power-loss, write-cache, filesystem-journal replay, torn-write or disk-fault qualification. It tests the shared publication primitive with synthetic AnchorVault records, not every business-level multi-store transaction or a complete RecoveryToken consume/verify lifecycle at every boundary. The two post-unlink checkpoints have no durable interruption marker visible; an operation may have committed even though the caller saw no response. Do not infer failure or retry based solely on a lost response; independently compare expected records/receipts. No automatic marker clearing, recovery, restoration, production authorization or rollback resistance. Real storage-fault qualification and independently authorized forward recovery remain separate release gates.
