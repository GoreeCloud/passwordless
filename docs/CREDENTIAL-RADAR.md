# CredentialRadar

> Internal revision rev.4 | Last edited 2026-12-23T09:48:24+00:00 | Development subset; not released

CredentialRadar reviews SSH access files and points out the entries that need a
decision before a server goes password-free. An `authorized_keys` file says who may log
in, a `known_hosts` file says which servers this machine trusts, and a certificate says
how long a key works and under which names.

    gc-passwordless radar authorized-keys < ~/.ssh/authorized_keys
    gc-passwordless radar known-hosts < ~/.ssh/known_hosts
    cat ~/.ssh/*-cert.pub | gc-passwordless radar certificates
    gc-passwordless --json radar known-hosts < ~/.ssh/known_hosts

It reads standard input only. It does not search for files, contact a server,
change a key or decide who may log in.

## What it reports for authorized_keys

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

## What it reports for known_hosts

`weak_key`, `trusts_certificate_authority`, `rejected_by_openssh`,
`unsupported_key_type` and `malformed_entry` mean the same as above. In addition:

| Finding | Meaning |
|---|---|
| `matches_every_host` | The key or CA is trusted for any server name, not a named one |
| `different_key_for_same_host` | One name has two keys of the same type. One is probably old, and ssh accepts either |
| `key_also_marked_revoked` | The key is trusted here but marked `@revoked` elsewhere in the file. ssh applies a revocation only to the names on its own line |

Advisories: `host_names_not_hashed` (the file shows which servers you use),
`key_used_on_several_lines`, `marked_revoked` and `rsa_below_3072_bits`. A `@revoked`
line is not checked for key strength, because revoking a weak key is correct.

Hashed names cannot be compared, so two keys for one hashed host are not detected.
`ssh-keygen -F HOST` finds them when the name is known.

## Comparing servers

The same key is often allowed on several servers, but limited on only some of them.
Collect the files in one folder, then compare them:

    tail -n +1 home.keys vps.keys | gc-passwordless radar compare-keys

`tail` writes a `==> NAME <==` line before each file. Those lines only separate the
files; the names are never printed. Results use file numbers in the order given.

| Finding | Meaning |
|---|---|
| `limited_in_some_files_only` | The key has a `from=` limit, forced command or `restrict` in one file but not in another |
| `expires_in_some_files_only` | The key has an expiry in one file but not in another |
| `authority_in_some_files_only` | The key is trusted as a CA in one file but not in another |

`no_source_command_or_restrict_limit` is an advisory when no copy of the key has a
limit. The comparison says whether a limit exists, not whether two limits are equal,
so review the lines themselves before relying on them.

Statuses are `no_shared_keys`, `shared_keys_found` and `review_required`. Lines that
cannot be read are counted in `unusable_entries` and always need review. Between 2 and
16 files are accepted, with the same total size and entry limits as one file. A line
inside a file that looks like a `tail` header would be counted as a new file.

Public keys are not secret, but the files show who can reach which server. Keep the
copies private and delete them afterwards.

## What it reports for certificates

Each line holds one user or host certificate. `weak_key`, `expired`,
`touch_not_required`, `rejected_by_openssh` and `malformed_entry` mean the same as above.
`rejected_by_openssh` also covers a certificate that was changed after it was signed.

| Finding | Meaning |
|---|---|
| `never_expires` | No end date, so the key works until its authority is replaced or the certificate is revoked |
| `no_names_listed` | The certificate names no user or host. Before OpenSSH 10.3, one trusted through a `cert-authority` line can log in as any account with that line, and `ssh` accepts one for any host |
| `matches_every_host` | A host certificate for `*`. Tested versions 9.6 and 10.0 refuse it; OpenSSH 10.3 and later support such wildcards |
| `not_yet_valid` | The start date has not been reached |
| `unsupported_critical_option` | sshd or ssh refuses the certificate because of an option it must understand |
| `weak_authority_key` | The authority signed with DSA or RSA below 2048 bits |
| `sha1_signature` | Signed with the old `ssh-rsa` method, which OpenSSH refuses by default |
| `not_a_certificate` | A plain key was pasted where a certificate belongs |

Advisories: `valid_for_more_than_30_days`, `rsa_below_3072_bits`, and
`no_source_command_or_restrict_limit` for a user certificate with no source address limit,
no forced command and at least one permission such as a terminal or forwarding.

A result does not say whether anyone trusts the authority or whether the certificate has
been revoked. To check one certificate against an authority you chose, use
[CertGuard](TRUST-CERT.md).

OpenSSH checks each certificate's encoding and signature. CredentialRadar then reads the
signed data directly, because `ssh-keygen -L` prints key IDs and names exactly as written.
A certificate can carry line breaks there and make that text show a false expiry.

## Status and exit codes

For one file or a set of certificates, the status is `no_entries`, `no_selected_findings`, `advisories_only` or
`review_required`. A completed review exits 0 whatever it finds, so read the
status. Refused input or an unavailable inspector exits 2.

## Limits

- At most 64 KiB of text and 256 entries. Text containing a private key header is
  refused.
- The 2048 and 3072-bit thresholds and both 30-day limits are review defaults, not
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

`tests/radar_fixture.py` compares 49 verdicts with a real `sshd` running on pipes,
with disposable keys and no network listener. It covers entries sshd accepts and
entries it ignores. That comparison corrected three assumptions made from reading
the OpenSSH source: empty comma slots are allowed, seconds run to 61, and some
option values depend on the server. `tests/known_hosts_fixture.py` does the same
for 33 `known_hosts` files and the real `ssh` client. `tests/certificates_fixture.py`
checks 29 certificates with both programs.

All three run in CI against OpenSSH 9.6p1 on Ubuntu 24.04 and OpenSSH 10.0p2 on Debian 13.
Other versions are not qualified.

Until December 22, 2026, an entry with an accented character or more than 8,192
characters was wrongly called `malformed_entry`, although sshd accepts it.

To roll back, revert the source change. No stored data or host setting is involved.
