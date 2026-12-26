# Threat model

> Internal revision rev.8 | Last edited 2026-12-26T10:34:52+00:00 | Development source; not released

This covers every command in the current development source. It says what each one
protects, what it relies on, and what is still open. It is a self-review by the
author, not an independent audit, and it does not approve production use.

A test fails if a command is added without being listed here.

## What is protected

1. **Trust decisions:** which certificate authority (CA), keys and revocation list
   are current. Losing a revocation is the worst outcome, because a stolen key would
   work again.
2. **Single use:** a signed challenge must not be accepted twice.
3. **Evidence:** ledger, journal and archive records must not change unnoticed.
4. **Private keys and personal details:** these must not reach output or logs.
5. **Access itself:** the tool must not lock the owner out of a server.

## Who might attack

| Attacker | Position | In scope |
|---|---|---|
| A. Sender of bad input | Controls a key, signature, revocation list or transcript | Yes |
| B. Another local user | Has an account on the machine, not root | Yes |
| C. Holder of an old key | Has a key or certificate that was revoked or expired | Yes |
| D. Someone who sees output | Reads logs, terminals or JSON results | Yes |
| E. Someone who restores old data | Can roll back a disk, backup or virtual machine | Detection only, and only against values kept elsewhere |
| F. Same user or root | Runs as the owner or as root | No |

F is out of scope because that attacker can replace the program and every record.
This is the main reason the tool cannot yet be trusted to grant access: the signer
and the current-state records need to live somewhere F cannot reach.

## What everything relies on

- The Linux kernel and file system, `/proc`, and `/dev/urandom`.
- The installed `ssh-keygen`, `timeout`, `sha256sum` and `date` in
  `/usr/bin`. OpenSSH does all signature, certificate and revocation list
  cryptography. This project implements none.
- A `/tmp` owned by root with the sticky bit set.
- The system clock, for certificate, checkpoint and key expiry.

## Shared controls

| Control | Stops |
|---|---|
| Input size limits, strict framing, no control bytes, exact re-encoding of stored records | A |
| Helpers start from fixed paths, without a shell, with a cleared environment, a 3-second limit and at most 64 KiB of output | A, B |
| Stores must be absolute paths, private to the owner (0700, files 0600, one link), and are refused for root | B |
| Every directory and symlink leading to a store must belong to root or the owner, and must not be writable by others unless sticky | B |
| Fixed labels in refusals; no rejected input, key material or paths in output | D |
| One lock per store, staged write, sync, publish, sync, read back | Crashes and races |
| A lock or staged file left by a crash blocks the store until someone reviews it | Silent damage after a crash |
| A challenge is marked used before its signature is checked, even if the check then fails | Replay by A or C |
| Challenges last at most 120 seconds and are tied to the current boot | Replay by C |

## Commands

### Read-only checks that use no store

`status`, `doctor`, `capabilities`, `policy default`, `policy check`,
`audit ssh-config`, `migrate --dry-run`, `radar authorized-keys`,
`radar known-hosts`, `radar compare-keys`, `radar certificates`,
`device inspect`, `cert inspect`, `ssh profile`, `fresh key-id`

- **Main risk:** someone treats a clean result as permission to change a server.
- **Controls:** results carry `authorized: false`. Migration always lists the steps
  still required. `radar certificates` reads the signed data, not `ssh-keygen` text that a
  crafted key ID could forge. CredentialRadar verdicts are compared with the real
  ssh and sshd.
- **Still open:** input may be forged or out of date. The SSH profile can be
  overridden on the command line, so it is a safe default and not enforcement.

### Challenges and signatures

`proof challenge`, `proof verify`, `cert verify`, `nonce issue`, `nonce verify`,
`certflow issue`, `certflow verify`, `authority issue`, `authority verify`,
`guard issue`, `guard verify`, `fresh prepare`, `fresh verify`

- **Main risks:** replay, a signature made for one purpose used for another, and a
  revoked key being accepted.
- **Controls:** each purpose has its own SSHSIG namespace. The `nonce`, `certflow`,
  `authority` and `guard` challenges are single-use. Certificate checks use a stored
  CA and revocation list, one principal and a lifetime of at most 30 minutes.
- **Still open:** `proof verify`, `cert verify` and `fresh verify` keep no record of
  use, so the same valid input passes again. Never use them alone as a login decision.
  Restoring a virtual machine snapshot could bring back an unused challenge along with
  its boot identity; this has not been tested.

### Enrolled keys

`device enroll`, `device status`, `device revoke`

- **Main risk:** enrolling an attacker's key.
- **Controls:** duplicate keys are refused, revocation cannot be undone, and at most
  32 keys are stored.
- **Still open:** enrollment records a key that the owner supplies. It does not prove
  who holds it or that it is on hardware, including for P-256 keys. Hardware
  attestation is not checked. No real security key has been tested.

### Trust, revocation and policy

`trust anchor`, `trust krl`, `trust status`, `trust revision`, `trust successor`,
`trust prove`, `authority init`, `authority status`, `authority revoke`,
`ledger init`, `ledger append`, `ledger status`, `ledger verify`,
`ledger continuity`, `ledger revoke`, `policy save`, `policy show`, `vault init`,
`vault status`, `vault update`, `vault history`

- **Main risks:** a revocation is dropped, or an older list or looser policy is put
  back.
- **Controls:** successors may only add revocations. Updates must name the expected
  current value. Policy updates may only tighten. Ledger entries are hash-linked, and
  `ledger continuity` compares them with values kept elsewhere.
  A certificate subject may be Ed25519 or P-256, and either can be revoked by key.
- **Still open:** someone who can restore all the stores together (E or F) leaves them
  consistent with each other. Only values kept on another system reveal that, and no
  such system is connected yet. `authority revoke` and `ledger append` can leave a gap
  if used separately; use `ledger revoke`.

### Recovery

`recover inspect`, `recover receipt`, `recover compare`, `recover reconcile`,
`recover prepare`, `recover verify`, `recover token-issue`, `recover token-verify`,
`recover token-status`, `recover journal-review`, `recover seal-prepare`,
`recover seal-verify`, `recover anchor-prepare`, `recover anchor-verify`,
`recover anchor-init`, `recover anchor-status`, `recover anchor-advance`,
`recover anchor-check`, `recover custody-check`, `recover custody-advance`,
`recover forward-plan`, `recover forward-check`

- **Main risk:** a crash is used as a reason to restore older trust.
- **Controls:** these commands describe and compare. None repairs a store or removes a
  lock. Approvals are signed and short-lived. Those made with `token-issue` are also
  single-use, and the approver's key must differ from the key being revoked. Process
  kills are tested at 107 points, with both types of revoked key where one is involved.
- **Still open:** there is no repair command, so a blocked store needs manual review.
  Power loss and disk faults are untested. Several stores cannot be read at one instant,
  so stop other writers first.

### Test certificate issuer

`signer fixture`

- **Main risk:** a test CA becomes trusted by a real server.
- **Controls:** each run makes a new CA, deletes its private key before returning the
  certificate, and reports `production_authority: false`.
- **Still open:** if the process is killed part-way, an unencrypted test CA key can
  remain in a private `/tmp/gc-pw-sign-*` folder. Never add a fixture CA to a server.

## Found while writing this

**A store could be swapped through a shared parent folder (fixed).** The tool checked
the store folder but not the folders above it. Where one of those was writable by
others, attacker B could rename one of the owner's stores over another. In a test, a
60-second certificate policy became an older 30-minute one, and the same method would
bring back an old revocation list. B could not read or forge a store. Every directory
and symlink on the path is now checked. A store below a group-writable folder is also
refused, so run `chmod g-w` on that folder or move the store.

No released version was affected, because there is none.

## Before any production use

| Gap | Why it matters | Roadmap |
|---|---|---|
| Signer and current-state records outside the owner's account | Attacker F, and E's rollback | GC-PW-002, GC-PW-006 |
| Verified people and roles | Commands trust whoever runs them | GC-PW-003, GC-PW-007 |
| Real security keys | Software keys can be copied | GC-PW-001 |
| Tested login and recovery on disposable machines | Lockout | GC-PW-002, GC-PW-003 |
| Power-loss and disk-fault tests | Lost or partial revocations | GC-PW-003 |
| Dependency findings resolved or accepted | OpenSSH and its libraries do the cryptography | GC-PW-008 |
| Independent security review | This document is a self-review | GC-PW-008 |

## Chip key helper

> Section added 2026-12-24T03:49:32+00:00; edited 2026-12-26T10:34:52+00:00

`tools/chip_key.py` runs separately from the main program.

- **Main risk:** another user on the machine learns the PIN, or the owner believes the chip
  protects more than it does.
- **Controls:** the PIN is read only from a terminal with echo off and never appears in a
  command line. A key folder with anything in it is never changed, and a failed run removes
  only the folder it created. Other people cannot read the folder.
- **Still open:** malware running as the owner can capture the PIN or use the key while it
  is unlocked. Python cannot reliably erase the PIN from memory. Wrong guesses are limited
  by the chip's own lockout, which other uses of the chip share.
