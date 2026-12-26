# PassSSH — isolated authentication qualification

`gc-passwordless ssh profile` prints a conservative OpenSSH client config; it writes no files and makes no connection. `--json ssh profile` reports availability and no authorization. Use only as a separate explicit `ssh -F PROFILE` configuration after independent host-key verification, and provide an approved identity and certificate plus an explicit known-hosts file. The profile disables password and keyboard-interactive login, default identity paths, agent use, forwarding, TTY requests, connection sharing, local commands, proxy and automatic host-key updates. Strict host verification is mandatory within the profile; OpenSSH command-line overrides remain possible, so this is not a security enforcement boundary. It can use explicitly supplied bare public-key credentials where the remote server permits them; certificate-only enforcement is server-side. No live host enrollment, login automation, CA issuance, Identity integration, FIDO or CertGuard/NonceGuard integration is claimed.

`python3 tests/ssh_fixture.py target/release/gc-passwordless` runs as a nonroot Linux user with trusted installed OpenSSH client/server, Python 3 and an existing sshd runtime directory. Each test uses new disposable Ed25519 keys, isolated config and KRL, current unprivileged account, `sshd -i` over process pipes via a fixed fixture ProxyCommand, strict pinned synthetic host key, no network listener, no system configuration edits, no sudo, no service restarts. Server forbids password and keyboard-interactive access, ordinary authorized keys, forwarding and TTY; uses CA/KRL and forces a harmless marker command. Current account and shell must be usable by unprivileged sshd; not a sandbox against hostile local accounts. Temporary material removed on ordinary exit. No real user credentials imported. Test cases: valid cert, missing known hosts, wrong host key, wrong private key, bare key, wrong CA, wrong principal, expired/future cert, revoked certificate/CA, valid after fixture reset, missing KRL. An initial AuthorizedPrincipalsFile-based test rejected the synthetic principal on the local nonroot environment; use certificate principal equal to current fixture account, leaving custom principal mapping unqualified. No production configuration or live network access tested. Never use this fixture with production keys.

Local development validation: OpenSSH 9.6p1 Ubuntu-3ubuntu13.20, Rust 1.85.0. Hosted CI requires existing OpenSSH server/runtime directory and unprivileged usable runner account; failure blocks merge. No dependency installation or privileges are requested by the harness. Refer to OpenSSH ssh_config(5), sshd_config(5), ssh-keygen(1) and the prior pinned source audit; no upstream code copied. Full security/dependency audit, revocation distribution, policy enforcement, identity and recovery remain open.

## Keys held in a TPM 2.0 chip

> Section added 2026-12-24T02:51:48+00:00; edited 2026-12-26T10:34:52+00:00

A P-256 key inside a TPM 2.0 chip can log in with this profile, either with a short-lived
certificate or as a plain key in `authorized_keys`. OpenSSH reaches the chip through
`tpm2-pkcs11`.

### Create a chip key

    python3 -I tools/chip_key.py create LABEL

This asks for a new PIN at a hidden prompt, creates the key inside the chip and prints the
public key. The files go to `~/.tpm2_pkcs11`, or to a folder you name. The folder must be
new, or empty and private. The files are useless
without the chip, and nothing is stored in the chip itself.

    python3 -I tools/chip_key.py change-pin LABEL

The PIN needs 6 to 32 characters. It is never put in a command line, where other users on
the machine could see it. `tpm2_ptool` does that, and passes a value made from the PIN to
other programs too. **There is no PIN reset:** if the PIN is lost, create a new key.

To log in with it:

    ssh -o PKCS11Provider=/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so -i ~/.tpm2_pkcs11/key.pub HOST

On ARM64, use `aarch64` in that path.

### What was tested

`tests/tpm_ssh_fixture.py` tests this against `sshd` on pipes with no network listener:

    python3 tests/tpm_ssh_fixture.py target/release/gc-passwordless

The test creates its key with `tools/chip_key.py`. It needs `tpm2-tools`, `libtpm2-pkcs11-1`, `libtpm2-pkcs11-tools` and access to
`/dev/tpmrm0`. It stores nothing in the chip and deletes the key afterwards. CI runs it
against an emulated chip (`tests/tpm_emulated.sh`), where it also enters a wrong PIN and
clears the chip.

| Situation | Result |
|---|---|
| Chip key with its short-lived certificate, or listed in `authorized_keys` | Accepted |
| Chip key without its certificate, or the certificate with another key | Refused |
| Wrong PIN | Refused; the correct PIN still works afterwards |
| PIN changed | The old PIN is refused and the new one works |
| Chip key revoked, with or without a certificate | Refused |
| Copied key folder on a machine without the chip | Refused |
| Chip cleared | Refused; a separate recovery key still logs in |

Things to know before using a real key:

- **Name the key.** The profile ignores chip keys that are not named. Give the public key
  file with `-i` as well as `PKCS11Provider`.
- **Allow the PIN prompt.** The profile sets `BatchMode yes`, which also blocks the PIN.
  Use `-o BatchMode=no` for a key with a PIN.
- **Do not use `tpm2_ptool` for a real key.** It shows the PIN in command lines, and its
  `init` stores a parent key in the chip by default.
- **Anyone running as your account can use the key while the PIN is unlocked.** The chip
  stops the key from being copied, not from being used on that machine.
- **Wrong PINs count toward the chip's lockout,** which other uses of the chip share.
- **Keep a separate recovery key.** A cleared or broken chip cannot be recovered.
