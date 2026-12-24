# Planned features

> Internal revision rev.2 | Last edited 2026-12-24T02:51:48+00:00 | Development subset; not released

None of this works yet. The [roadmap](ROADMAP.md) sets the order and the gate for each
milestone, and there are no delivery dates.

| Priority | Capability | Depends on | Accepted when |
|---|---|---|---|
| Next | Guided key replacement plan in CredentialRadar | Nothing; read-only | The plan keeps a tested way in at every step |
| Next | Lasting TPM device key | A tested recovery key, and a way to set a PIN privately | A real login works, and access is regained without the chip |
| Next | PassSSH: SSH with short-lived certificates | Managed certificate issuer | Isolated login, lockout and revocation tests pass |
| Next | SafeSwitch: staged move away from passwords | PassSSH | A second working login is proven before each change |
| Later | PassSudo, PassLogin and PassApprove | PassSSH and recovery drills | Each approval is tied to one exact action, and failures deny access |
| Later | PassService, PassAPI and PassGit | Certificate issuer | Expiry, renewal and replay tests pass |
| Later | Terminal, web, Android and Linux interfaces | Stable commands | Accessibility and visual review pass |
| Later | PassBoot and offline access | Tested recovery | Recovery works without the network |

Rewriting the tool in Codi, GoreeCloud's own language, waits until Codi can build
command-line tools that pass the same tests.
