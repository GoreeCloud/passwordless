# Competitive objectives

> Internal revision rev.1 | Last edited 2026-12-23T09:48:24+00:00 | Development subset; not released

These are goals to test against, not claims to be better than another product. The linked
reports show problems that people have had. Their current status was not checked.

| Problem reported elsewhere | Goal for Passwordless | Status |
|---|---|---|
| Sign-in hangs or needs a browser on a server ([1](https://github.com/cli/cli/issues/13445), [2](https://github.com/cli/cli/issues/14089), [3](https://github.com/gravitational/teleport/issues/7838)) | Every server command works without a display or browser | Met by current commands; sign-in is not built |
| Unclear errors when a certificate authority is not trusted ([4](https://github.com/gravitational/teleport/issues/12808)) | Say which check failed, and never trust an unknown authority | Partly met |
| Logout behaves differently between tools ([5](https://github.com/gravitational/teleport/issues/33681)) | One documented and tested logout | Not built |
| Expired identities are hard to renew ([6](https://github.com/spiffe/spire/issues/2061)) | Tested expiry, renewal and outage behavior | Expiry tested; renewal not built |

Compared with running `ssh-keygen` by hand, CredentialRadar aims to explain what a key or
certificate allows and to stay correct when its text is crafted to mislead. Its verdicts
are compared with the real OpenSSH programs on every change.

There are no performance or usability measurements yet.
