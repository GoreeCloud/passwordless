# RecoveryAnchor — signed journal progression evidence

Development-only detached signed forward links between completed recovery journals. Reuses RecoverySeal's detached Ed25519 SSHSIG verification, RecoveryGuard's exact receipt framing, descriptor-anchored observations and RecoveryJournal's existing progression checks. No new persistent store or signing service.

`gc-passwordless [--json] recover anchor-prepare PRIOR CURRENT PRIOR_RECEIPT CONTEXT` requires two distinct existing absolute owner-private quiescent directories, each with a nonempty completed canonical journal. PRIOR_RECEIPT must be independently retained from the accepted previous checkpoint. CONTEXT is an independently retained 64 lowercase hex archive identifier. Both snapshots must be unobstructed; active, pending, empty, legacy, unsafe and aliased stores are refused. All prior terminal entries must be preserved exactly; new lifecycles must extend the history. Equal receipts are refused, and repeated content and inventory checks apply to both stores. The output is four exact LF-terminated lines:

```text
goreecloud-passwordless-recoveryanchor-v1
context=CONTEXT
prior=PRIOR_RECEIPT
next=NEXT_RECEIPT
```

Review the exact intended advancement independently. Sign externally in SSHSIG namespace `goreecloud-passwordless-recoveryanchor-v1`. `gc-passwordless [--json] recover anchor-verify PRIOR CURRENT PRIOR_RECEIPT CONTEXT SIGNER_PIN` reads the approver's bare Ed25519 public key line, four exact statement lines and LF-terminated SSHSIG armor from stdin. Verifies the pinned signer, context, both exact receipts, preserved history, signature, and repeated observations after signature verification. Exit 0 returns the next receipt (JSON field `next_receipt`) for independent retention; exit 2 refuses. No private key ingestion. No changes to either journal's contents; read access times and temporary public scratch data may change. No automatic promotion or update of an external anchor.

Keep the accepted latest receipt, snapshot, signed links, context and approved signer pin in an independently protected custody domain. Never derive the expected prior receipt solely from the supplied untrusted snapshot. An independently trusted signer can still approve forged new events; signatures do not establish outcome provenance or Identity enrollment. Repeated verification is intentionally allowed. Old complete links and identical copies can verify, and a signer can sign competing successors. This is not trusted time, global freshness, fork prevention, automatic rollback resistance, independently authorized repair or production approval. Quiescence is required; repeated observations are not an atomic cross-store snapshot. No automatic restoration or deletion, and no real power-loss qualification. Tests use disposable journals and software keys; validate forward link, wrong signer and namespace, mismatched prior receipt, modified prefix/suffix, rollback to identical prior, active and obstructed stores, and unchanged evidence.

[AnchorVault](ANCHORVAULT.md) optionally retains a local current receipt and serializes signed forward-link advancement. Independent custody is still required.
