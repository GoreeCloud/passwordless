# Features

Development foundation: read-only status, doctor, capabilities, audit ssh-config, migrate --dry-run, policy default/check, device inspect and cert inspect. No authentication, signing, host mutation or release. See FOUNDATION.md for evidence boundaries. Planned modules: PassSSH, PassSudo, PassLogin, PassDevice, PassCert, PassAgent, PassService, PassBoot, PassGit, PassAPI, PassTrust, PassApprove, PassAudit, PassRecover, PassDoctor and PassMigrate. Signature capabilities: PassFlow, TouchApprove, TrustMesh, Ephemeral Access, SafeSwitch, OfflineTrust, CredentialRadar (first subset implemented, below) and CommandLock. Planned CLI gc-passwordless (gcpw), daemon gc-passwordlessd, local or centrally managed access, REST/OpenAPI and scoped MCP. WebAuthn/FIDO2, OpenSSH certificates, PAM, OIDC, mTLS and SPIFFE are candidates subject to qualification. No anonymous privileged access, no broad passwordless sudo, no automatic lockout-prone migration.

See LOCAL-POLICY.md for advisory policy and public credential inspection limits; no actual enrollment, trust validation, certificate issuance or enforcement.

Owner-local create-only policy save/show and detached Ed25519 signature verification against a supplied challenge/key are implemented development subsets; neither authorizes access or establishes freshness. See LOCAL-STATE-PROOF.md.

DeviceRegistry and NonceGuard: owner-nominated local key records, revocation, boot-scoped expiring single-use challenges and signature verification against stored key. No authenticated session, identity proof or access grant.

TrustAnchor and CertGuard: create-only owner-selected CA and KRL snapshots, restricted Ed25519 and P-256 certificate signature verification with principal, validity and revocation checks against the supplied snapshot. No freshness or authorization.

PassSSH development subset: strict client profile generator and real isolated OpenSSH certificate login regression fixture. No production connection or signing service.

PassSigner development subset: fresh disposable CA per invocation, explicit public-key input, stored policy TTL ceiling and restricted certificate output; tested with isolated SSH and CertGuard. No production issuer or authorization.

CertFlow development subset: single-use certificate challenge, registered subject and exact CA/KRL snapshot binding, separate signature namespace and same-boot expiry; no production authorization.

TrustSync development subset: snapshot digest/version inspection and create-only additive revocation successors, expected parent digest check, interrupted-stage refusal. No trust freshness or active selection enforcement.

TrustAuthority development subset: local active revision record, additive revocation activation and authority-bound managed single-use certificate verification; no production authorization or global freshness.

PolicyVault development subset: 64-revision local history, opaque revision tokens, tighten-only updates, shared policy-store lock and PassSigner compatibility. No production policy enforcement or distributed authority.

RecoveryGuard development subset: bounded redacted inspection of policy, registry, authority and trust stores, marker/stage evidence and observed inventory-change detection; no automatic repair or recovery authorization.

RecoveryGuard also supports private exact-content receipts and read-only comparison; indeterminate registry inventory operations retain their lock marker.

TrustLedger development subset: bounded local hash-linked authority observations, expected-head conflict detection, exact-next-version checks and RecoveryGuard ledger inspection/receipts; no signed or automatic history.

TrustFresh development subset: explicit public signing-key digest, canonical time-bounded checkpoint, current authority/ledger match and external SSHSIG verification; no nonce consumption, global freshness or authorization.

FreshGuard development subset: random single-use checkpoint challenges with stored signer pin, exact statement binding, 1–120s same-boot expiry, durable consume-before-verify and RecoveryGuard sixth store kind; no distributed freshness or authorization.

TrustLedger supports coordinated additive revocation with current-head/digest checks, dual locks, ledger-before-authority publication and fail-closed interruption handling. Legacy independent commands remain available.

RecoveryGuard supports cross-store reconciliation with independently retained prior head, validated ledger tail and exact old/new snapshot digests; no repair authorization or additive proof.

TrustProof development subset: independently retained old/new snapshot digests, restricted explicit-key KRL exact-set comparison and single nominated addition; no general KRL proof, freshness or authorization.

RecoveryApprove development subset: signed short-lived review of ledger-ahead evidence, restricted TrustProof and marker metadata binding; no execution token, nonce consumption or repair authority.

RecoveryToken development subset: stored exact signed-review challenge, random nonce, pinned approver distinct from nominated key, consume-before-verification, same-boot expiry and seventh RecoveryGuard store kind. No repair authority.

RecoveryJournal development subset: 64-entry outcome history co-published with RecoveryToken state; pending consumption blocks further attempts, redacted status and receipt coverage, explicit reviewer revocation and CA-key rejection at verification. No execution or signed audit history.

RecoverySeal development subset: exact completed-journal receipt, external Ed25519 signature, independently expected archive context and signer pin, repeated read-only checks; no outcome provenance, freshness or repair authorization.

RecoveryAnchor development subset: signed exact prior/next receipts, preserved completed history and independent expected context/pin; next receipt returned for external retention. No automatic anchor advancement, fork prevention, repair or freshness.

AnchorVault development subset: signed initialization, fixed archive context/pin, serialized expected-receipt advancement, independent receipt comparison and eighth RecoveryGuard store kind. No external custody or repair authority.

AnchorCustody development subset: compare independently retained receipt, context, signer pin and revision under existing AnchorVault lock; require independently nominated successor receipt for signed advancement. No live custody backend.

Shared StoreFormat qualification: two test matrices cover 15 actual child-process SIGKILL boundaries across create-only and replacement publication. Marker-preserving refusal and post-unlink complete record observation tested; no host power-loss or disk fault qualification.

RecoveryToken verification lifecycle qualification: 26 actual SIGKILL cases across pending consumption, verification, outcome publication and unlock; replay refused at all tested boundaries.

Coordinated revocation qualification: 20 SIGKILL cases through successor snapshot, ledger and authority publication and unlock. Verified recovery diagnoses, exact additive successor, preserved markers and stale retry refusal. No power-loss or repair qualification.

ForwardPlan development subset: independently expected prior/next heads and old/new digests, exact additive proof, RecoveryApprove evidence binding, proposed raw authority SHA-256 and unchanged published ledger/snapshot receipts. No execution or repair authorization.

ForwardCheck development subset: compare exact retained target authority hash, ledger/snapshot receipts and expected heads/digests; revalidate additive proof and distinguish matched blocked state from unobstructed match. No execution provenance or authorization.

CLI discovery: help, human capabilities and JSON capabilities share one static inventory of all implemented command forms. Human output now lists one complete syntax per line rather than compressed families; JSON capabilities fields and order are unchanged. Invalid command/argument combinations in JSON mode return a redacted schema-1 `invalid_command_or_arguments` response and exit 2. In JSON mode, badly encoded arguments return `invalid_argument_encoding`, and input that is oversized, not UTF-8 or contains control bytes returns a structured refusal (`invalid_bounded_input` for commands without their own label). Without `--json`, the redacted stderr messages are unchanged. `tests/json_contract.py` checks every advertised command. No changes to command dispatch, trust behavior or authorization.

CredentialRadar development subset: read-only review of one supplied `authorized_keys` file for weak, expired, soon-expiring, duplicate, unusable and unrestricted entries and trusted certificate authorities. Line numbers and fixed labels only. It also reviews `known_hosts` for weak, conflicting, revoked and catch-all server keys, and compares `authorized_keys` files from several servers for keys that are limited in only some of them. It reviews SSH certificates for missing expiry, missing names, weak authorities and options OpenSSH refuses. 111 verdicts compared with real OpenSSH 9.6 and 10.0. No file discovery, key removal, host change or authorization.

P-256 keys: devices and certificate subjects may be ECDSA P-256 as well as Ed25519, so a key held by a TPM 2.0 chip can answer challenges, hold a short-lived certificate and be revoked. Authorities, reviewers and checkpoint signers remain Ed25519. Enrollment is not proof of hardware. On December 23, 2026 a temporary key inside an Intel TPM 2.0 chip answered three challenges and one certificate challenge, and replayed, altered and revoked attempts were refused. The same chip then logged in to an isolated sshd, with a short-lived certificate and as a plain key; see PASS-SSH.md.

Chip keys: `tools/chip_key.py` creates a P-256 SSH key inside a TPM 2.0 chip and changes its PIN. The PIN is read at a hidden prompt and passed to the tpm2-pkcs11 library in the same process, so it never reaches a command line. The random administrator PIN is discarded, so there is no PIN reset. No server change, enrollment or authorization.
