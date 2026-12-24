# Implemented features

> Internal revision rev.3 | Last edited 2026-12-24T03:49:32+00:00 | Development subset; not released

Everything here is source code tested with disposable keys. Nothing is released,
installed or used for real access, and no result grants access. [Features](FEATURES.md)
has the details and test evidence for each part.

| Area | What works today | Guide |
|---|---|---|
| CredentialRadar | Reviews `authorized_keys`, `known_hosts` and SSH certificates, and compares servers | [Guide](CREDENTIAL-RADAR.md) |
| Diagnostics | Reports host readiness and reviews an SSH server configuration transcript | [Guide](FOUNDATION.md) |
| Policy | Local policy revisions that can only become stricter | [Guide](POLICYVAULT.md) |
| Chip keys | Creates an SSH key inside a TPM 2.0 chip and changes its PIN | [Guide](PASS-SSH.md) |
| Devices | Enrolls and revokes Ed25519 and P-256 device keys | [Guide](REGISTRY-NONCE.md) |
| Challenges | Single-use, short-lived challenges for keys and certificates | [Guide](CERTFLOW.md) |
| Certificates | Checks a certificate against a chosen authority and revocation list | [Guide](TRUST-CERT.md) |
| Revocation | Versioned local revocation with a linked history | [Guide](TRUSTLEDGER.md) |
| Recovery evidence | Signed reviews, journals and receipts. It never repairs anything | [Guide](RECOVERYGUARD.md) |
| SSH profile | Generates a strict client profile, tested with real certificate logins, including a key held in a TPM 2.0 chip | [Guide](PASS-SSH.md) |

## Supported platforms

Linux on AMD64 and ARM64, tested with OpenSSH 9.6p1, and on AMD64 with OpenSSH 10.0p2.
`gc-passwordless --help` lists every command.

## Known limitations

- There is no login service, background process, graphical interface or phone app.
- Chip keys were tested with temporary keys on one Intel laptop and on an emulated chip.
  They need a separate Python helper. FIDO security keys are untested.
- Interrupted processes are tested. Power loss and disk faults are not.
- No independent security review has been done.
