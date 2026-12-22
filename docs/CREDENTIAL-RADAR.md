# CredentialRadar

> Internal revision rev.1 | Last edited 2026-12-22T11:44:27+00:00 | Development subset; not released

CredentialRadar reviews one `authorized_keys` file and points out the entries
that need a decision before a server goes password-free.

    gc-passwordless radar authorized-keys < ~/.ssh/authorized_keys
    gc-passwordless --json radar authorized-keys < ~/.ssh/authorized_keys

It reads standard input only. It does not search for files, contact a server,
change a key or decide who may log in.

## What it reports

Each entry is identified by line number and algorithm. Output never contains key
material, fingerprints, comments, option values, names or addresses.

| Finding | Meaning |
|---|---|
| `weak_key` | DSA, or RSA below 2048 bits |
| `expired` | The expiry time has passed in every time zone |
| `expires_within_30_days` | The entry will stop working soon |
| `expiry_depends_on_server_time_zone` | The expiry has no `Z`, and the server's zone decides whether it has passed |
| `duplicate_key` | The same key appears on an earlier line, so removing one line does not remove access |
| `trusts_certificate_authority` | The line trusts every certificate that CA signs, within the line's limits |
| `touch_not_required` | A security key, or a CA for one, may be used without a touch |
| `unusable_options` | sshd ignores the whole entry because of its options |
| `option_value_unverified` | A forwarding, tunnel or environment value may or may not be valid on that server |
| `rejected_by_openssh` | OpenSSH cannot decode the key |
| `unsupported_key_type` | A certificate was pasted where a key belongs |
| `malformed_entry` | The line is not a usable entry |

Advisories are common in existing files and do not raise the status on their own:
`no_expiry`, `rsa_below_3072_bits`, and `no_source_command_or_restrict_limit` (no
`from=` limit, forced command or `restrict`).

The status is `no_entries`, `no_selected_findings`, `advisories_only` or
`review_required`. A completed review exits 0 whatever it finds, so read the
status. Refused input or an unavailable inspector exits 2.

## Limits

- At most 64 KiB of text, 256 entries and 8,192 bytes per line. Text containing a
  private key header is refused.
- The 2048 and 3072-bit thresholds and the 30-day window are review defaults, not
  enforced policy.
- The result covers the supplied text only. It does not cover other key files,
  `AuthorizedKeysCommand`, `sshd_config` limits, revocation lists or the validity
  of `from=` patterns. An entry without findings can still be refused, and one
  with findings can still work.
- Expiry uses the local clock, which is reported as `clock_verified: false`.
- `hardware_backed` describes the key format. It is not proof of a device.

## How it is checked

`ssh-keygen -l` decodes every key in one bounded call through the launcher that
`device inspect` already uses. A fixed public sentinel must come back with each
call, so a broken inspector is reported as unavailable instead of as a file of
bad keys.

`tests/radar_fixture.py` compares 46 verdicts with a real `sshd` running on pipes,
with disposable keys and no network listener. It covers entries sshd accepts and
entries it ignores. That comparison corrected three assumptions made from reading
the OpenSSH source: empty comma slots are allowed, seconds run to 61, and some
option values depend on the server. Behavior was compared with OpenSSH 9.6p1 on
Linux; other versions are not qualified.

To roll back, revert the source change. No stored data or host setting is involved.
