# CertFlow — local certificate challenge verification

CertFlow reuses the owner-local DeviceRegistry lock, durable challenge consumption, boot-scoped monotonic expiry and CertGuard verifier. No new cryptographic implementation or external Rust crate. It adds a certificate-mode challenge using the existing registered Ed25519 or P-256 subject, explicit principal, and SHA-256 digest of a complete nominated CA/KRL snapshot. The snapshot identifier is computed with fixed `/usr/bin/sha256sum` over `goreecloud-passwordless-trust-v1` LF, principal LF, canonical CA public key including LF, then exact KRL bytes. It identifies content, not a location, signed trust distribution, or freshness. The certificate subject fingerprint is compared to the registered bare key using OpenSSH SHA-256 fingerprints. Existing plain nonce records remain readable. A new optional trust field marks certificate-mode active records; older binaries may refuse these records. Do not downgrade while a certificate challenge is active.

`gc-passwordless [--json] certflow issue REG TRUST ID SESSION PRINCIPAL TTL` requires separate private registry and trust directories, a nonrevoked registered device, matching owner-selected principal, a complete parseable trust snapshot and TTL 1–120 seconds. Human output is nonce then trust digest on separate lines. JSON includes challenge, trust_snapshot and namespace. One active challenge per device across both modes; issuing another replaces it. To sign, use exact UTF-8/ASCII lines including the trailing LF on every line:

```text
device=ID
session=SESSION
nonce=NONCE
trust=SNAPSHOT_SHA256
```

SSHSIG namespace: `goreecloud-passwordless-certflow-v1`. `gc-passwordless [--json] certflow verify REG TRUST ID SESSION PRINCIPAL` reads only SSHSIG armor from stdin. It refuses wrong session or challenge mode without consuming; matching-context bounded attempts consume durably before checking expiry or signature. This includes malformed armor or changed trust. OpenSSH verifies the certificate signature, pinned CA, principal, wall-clock validity and nominated KRL; the restricted certificate profile and enrolled subject fingerprint must match. The original snapshot digest and exact verification-time snapshot content are checked. Local monotonic expiry is checked before and after verification; revocation and challenge use serialize within the same registry. A concurrent attempt cannot reuse a consumed challenge. Detached cert verify remains replayable and uses a distinct namespace.

No authenticated remote session or verified human identity, distributed replay prevention, trust freshness, production authorization or SSH access grant. Session is caller-selected context. Local owner and trusted filesystem, clock, procfs, OpenSSH and coreutils required. Rollback of registry state defeats local replay resistance. Interrupted writes/locks require independent owner inspection; no automatic destructive recovery. Local KRL is not proof of current revocation state. Use disposable keys and nonproduction trust only.
