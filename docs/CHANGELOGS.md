# Changelogs

> Internal revision rev.4 | Last edited 2026-12-26T10:34:52+00:00 | Development subset; not released

There are no releases. The version stays at 0.1.0 while the project is in development.
Older entries are summaries; the linked pull requests have the full record.

## 2026-12-26

- Fixed: `tools/chip_key.py create` refused an empty key folder left by other tools. It now uses one that is empty, private and not a link.

## 2026-12-23

- Added `radar certificates`, checked against the real `sshd` and `ssh`.
- Added the documentation files that every GoreeCloud repository needs.
- Tested a device key inside a real TPM 2.0 chip for the first time.
- Tested SSH logins with a chip key, on a real chip and in CI on an emulated one.
- Added `tools/chip_key.py`, which creates a chip key and sets its PIN without showing it to other users.

## 2026-12-22

- Added `radar authorized-keys` ([#38](https://github.com/GoreeCloud/passwordless/pull/38)), `radar known-hosts` ([#42](https://github.com/GoreeCloud/passwordless/pull/42)) and `radar compare-keys` ([#44](https://github.com/GoreeCloud/passwordless/pull/44)).
- Every refusal in JSON mode is now JSON ([#39](https://github.com/GoreeCloud/passwordless/pull/39)).
- Security: a store that another user could replace is refused. **Breaking:** a store below a group-writable folder no longer opens ([#40](https://github.com/GoreeCloud/passwordless/pull/40)).
- Added the [threat model](THREAT-MODEL.md) ([#40](https://github.com/GoreeCloud/passwordless/pull/40)).
- Added P-256 device keys ([#41](https://github.com/GoreeCloud/passwordless/pull/41)), certificates and revocation ([#43](https://github.com/GoreeCloud/passwordless/pull/43)).
- Fixed: accented or very long `authorized_keys` entries were wrongly called malformed ([#42](https://github.com/GoreeCloud/passwordless/pull/42)).

## 2026-12-10 to 2026-12-11

- First development source: diagnostics, policy, device keys, single-use challenges, certificate checks, revocation history and recovery evidence (up to [#35](https://github.com/GoreeCloud/passwordless/pull/35)).
