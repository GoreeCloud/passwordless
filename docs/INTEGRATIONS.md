# Integrations

> Internal revision rev.3 | Last edited 2026-12-24T03:49:32+00:00 | Development subset; not released

Passwordless runs on its own today. It connects to no GoreeCloud service, opens no network
connection and sends no telemetry.

## GoreeCloud platform systems

| System | Planned use | Status |
|---|---|---|
| GoreeCloud UI | Shared design for the web, phone and desktop interfaces | Not started |
| GoreeCloud Mesh | Limited, read-only status and review tools | Not started |
| GoreeCloud Identity | Who a person is, and which access they may ask for | Not started |
| Open Sync | Settings that are not secret. Never keys or credentials | Not started |
| Wardveil | Reports weak or misused credentials | Not started |
| GoreeShield | Consent and retention for access records | Not started |

All applicable systems must work and be tested before Passwordless can be called Anchor.

## Third-party software

| Software | Used for | Boundary |
|---|---|---|
| OpenSSH | All key, certificate and signature checks | Called by fixed path with a cleared environment, a time limit and an output limit |
| GNU coreutils | `timeout`, `date` and `sha256sum` | Same boundary |
| tpm2-tools and tpm2-pkcs11 | Optional chip keys, through `tools/chip_key.py` | The PIN goes only to the library, inside the helper's own process; nothing is stored in the chip |
| swtpm and tpm2-abrmd | Emulated chip in CI only | Disposable container |
| OpenSSL | Test signer only | Not used by the tool |

The Rust program has no third-party crates and does no cryptography of its own.
