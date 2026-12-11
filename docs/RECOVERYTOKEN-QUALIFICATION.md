# RecoveryToken — review consumption process interruption qualification

This development-source qualification extends [shared publication qualification](PUBLICATION-QUALIFICATION.md) to the actual RecoveryToken verify operation. Two matrices exercise 13 checkpoints each, using genuine externally signed Ed25519 recovery review evidence and malformed submitted evidence respectively. Each case issues a fresh challenge through the actual implementation. The genuine payload is independently verified before consumption; the child invokes the actual token verification workflow. All keys, snapshots and stores are disposable. The ledger-ahead fixture is reconstructed from a completed coordinated revocation with the original authority record and synthetic markers; this is not an actual coordinated revocation crash test. No live data or production authority is involved.

| Checkpoint after operation | Published review state | Marker retained |
| --- | --- | --- |
| Operation marker sync | active | yes |
| Consumption stage sync | active | yes |
| Consumption rename | consumed_pending | yes |
| Consumption directory sync | consumed_pending | yes |
| Consumption readback | consumed_pending | yes |
| Before verification | consumed_pending | yes |
| After verification | consumed_pending | yes |
| Outcome stage sync | consumed_pending | yes |
| Outcome rename | verified or rejected | yes |
| Outcome directory sync | verified or rejected | yes |
| Outcome readback | verified or rejected | yes |
| Marker removal | verified or rejected | no |
| Final directory sync | verified or rejected | no |

The parent waits for the selected boundary, kills only the disposable child with SIGKILL, confirms signal 9 and inspects the actual published journal. Each case checks canonical decoding, lifecycle state, unchanged nonce/evidence/pin, stage counts, marker preservation, and unchanged published authority/ledger/snapshot bytes and marker contents. At every marker-retaining boundary both issuance and replay refuse, and a recovery receipt is unavailable. At unlocked terminal boundaries status and receipt generation succeed but replay refuses as inactive. No pending state is mistaken for a successful verification. A lost response does not determine whether the review outcome committed; inspect independently retained evidence before any retry decision. Do not clear markers or restore consumed challenges.

Run as an ordinary nonroot developer in a reviewed source checkout:

```sh
cargo test --locked --offline --lib lifecycle_tests -- --nocapture
```

Two matrix tests run 26 actual subprocess termination cases. The ignored subprocess helper is invoked explicitly by those matrices. The parent reuses the existing bounded checkpoint wait and SIGKILL harness. Internal observations are no-ops for production callers, with no runtime fault switch or public CLI changes. Regular all-targets CI includes the matrices on both supported Linux architectures. The tests do not qualify power-loss, host crashes, physical write-cache durability, filesystem rollback, arbitrary invalid signatures or all expiry paths at every boundary. No actual forward repair, external custody or production authorization is implemented.
