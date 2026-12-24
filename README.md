# GoreeCloud Passwordless

**Password-free access. Trusted devices. Secure infrastructure.**

Planned native, open-source, Linux-first toolkit for headless SSH, scoped elevation, device trust, short-lived credentials, workload identity and safe migration. Unreleased development foundation: CLI diagnostics, advisory SSH transcript and policy validation, OpenSSH-backed public credential inspection. No authentication, signing or deployment. Target platforms: Linux AMD64/ARM64, CLI/TUI, web/PWA, Android and native Linux clients. No custom cryptography; qualified protocol reuse and independent security testing required.

- [Roadmap](docs/ROADMAP.md)
- [Implemented features](docs/IMPLEMENTED%20FEATURES.md) and [planned features](docs/PLANNED%20FEATURES.md)
- [Feature details](docs/FEATURES.md)
- [Objectives](docs/OBJECTIVES.md) and [competitive objectives](docs/COMPETITIVE-OBJECTIVES.md)
- [Integrations](docs/INTEGRATIONS.md)
- [Changelogs](docs/CHANGELOGS.md)
- [License](LICENSE) (Apache-2.0)

## Development

`cargo build --locked`, then `target/debug/gc-passwordless --help`. See [foundation boundaries](docs/FOUNDATION.md).

See [local policy and credential inspection](docs/LOCAL-POLICY.md) for the safety boundaries.

See [owner-local policy and signature verification](docs/LOCAL-STATE-PROOF.md) for new development-only commands.

See [DeviceRegistry and NonceGuard](docs/REGISTRY-NONCE.md) for owner-local enrolled keys and single-use challenge verification; no authentication or authorization.

See [TrustAnchor and CertGuard](docs/TRUST-CERT.md) for local CA/KRL snapshot and restricted certificate signature verification. No live SSH access.

See [PassSSH](docs/PASS-SSH.md) for the explicit opt-in strict OpenSSH client profile and isolated real certificate authentication fixture. No managed live access yet.

See [chip keys](docs/PASS-SSH.md#create-a-chip-key) for creating an SSH key inside a TPM 2.0 chip.

See [PassSigner](docs/PASS-SIGNER.md) for the ephemeral, development-only certificate issuer.

See [CertFlow](docs/CERTFLOW.md) for certificate-backed single-use local challenge verification.

See [TrustSync](docs/TRUSTSYNC.md) for immutable additive local revocation revisions; no automatic activation.

See [TrustAuthority](docs/TRUSTAUTHORITY.md) for managed owner-local active trust revision selection.

See [PolicyVault](docs/POLICYVAULT.md) for bounded, conflict-aware owner-local policy revisions.

See [RecoveryGuard](docs/RECOVERYGUARD.md) for bounded read-only inspection of local security stores.

RecoveryGuard supports exact-content SHA-256 receipts and comparison for quiescent local stores; these are not freshness or rollback proofs.

See [TrustLedger](docs/TRUSTLEDGER.md) for hash-linked observations of the active local trust authority and independent head comparison.

See [TrustFresh](docs/TRUSTFRESH.md) for signed time-bounded local checkpoint verification.

See [FreshGuard](docs/FRESHGUARD.md) for durable single-use signed checkpoint challenges.

Coordinated development revocation: see [TrustLedger](docs/TRUSTLEDGER.md) for ledger revoke, publication ordering and recovery boundaries.

Read-only coordinated trust recovery diagnostics: see [RecoveryGuard](docs/RECOVERYGUARD.md).

See [TrustProof](docs/TRUSTPROOF.md) for independently checkable explicit-Ed25519 revocation additions; general KRL semantics and repair remain outside scope.

See [RecoveryApprove](docs/RECOVERYAPPROVE.md) for signed forward-recovery review evidence; no repair execution.

See [RecoveryToken](docs/RECOVERYTOKEN.md) for durable single-use signed recovery review challenges; no repair execution.

See [RecoveryJournal](docs/RECOVERYJOURNAL.md) for bounded durable review outcome history and reviewer revocation checks.

See [RecoverySeal](docs/RECOVERYSEAL.md) for detached signed checkpoints of completed recovery journals.

See [RecoveryAnchor](docs/RECOVERYANCHOR.md) for signed forward links between completed journal receipts.

See [AnchorVault](docs/ANCHORVAULT.md) for owner-local archive receipt retention and signed compare-and-swap advancement.

See [AnchorCustody](docs/ANCHORCUSTODY.md) for guarded full-tuple comparison and signed successor advancement.

See [publication interruption qualification](docs/PUBLICATION-QUALIFICATION.md) for the shared store SIGKILL test matrix and explicit power-loss limitations.

See [RecoveryToken interruption qualification](docs/RECOVERYTOKEN-QUALIFICATION.md) for real SIGKILL review lifecycle testing.

See [coordinated revocation interruption qualification](docs/COORDINATED-QUALIFICATION.md) for 20 actual subprocess termination cases.

See [ForwardPlan](docs/FORWARD-PLAN.md) for read-only, exact target-record recovery proposals.

See [ForwardCheck](docs/FORWARD-CHECK.md) for read-only comparison with independently retained proposed postconditions.

See [CredentialRadar](docs/CREDENTIAL-RADAR.md) for a read-only review of weak, expired, duplicate and unrestricted `authorized_keys` entries, of the servers trusted in `known_hosts`, and of SSH certificates.

See the [threat model](docs/THREAT-MODEL.md) for what each command protects, what it does not, and the open risks.

### Discover commands

Use `gc-passwordless --help` or `gc-passwordless capabilities` for the full line-oriented command inventory. For integrations use `gc-passwordless --json capabilities`; do not parse human output. Unknown commands or argument combinations in JSON mode return schema 1, status `invalid_command_or_arguments`, `authorized=false` and exit 2. Rejected standard input and badly encoded arguments also return JSON in this mode, with nothing on standard error. This is development-only discovery, not proof that any operation is authorized.
