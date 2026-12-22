#!/usr/bin/env python3
"""Compare CredentialRadar verdicts with real sshd decisions, one entry at a time.

Uses disposable keys and an inetd-mode sshd on pipes; no listener, no live files.
"""
import json
import os
import pathlib
import pwd
import re
import subprocess
import sys
import tempfile
import time

SSH = "/usr/bin/ssh"
SSHD = "/usr/sbin/sshd"
KEYGEN = "/usr/bin/ssh-keygen"
# sshd must refuse an entry carrying any of these findings.
REFUSED = {"malformed_entry", "unsupported_key_type", "unusable_options",
           "rejected_by_openssh", "expired"}


def env(zone="UTC"):
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": zone}


def stamp(offset, form="%Y%m%d%H%M%S"):
    return time.strftime(form, time.gmtime(time.time() + offset))


def main(binary):
    if os.getuid() == 0:
        raise RuntimeError("fixture must run as unprivileged user")
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", user):
        raise RuntimeError("unsupported fixture account")
    with tempfile.TemporaryDirectory(prefix="gc-pw-radar-") as directory:
        d = pathlib.Path(directory)
        for name, args in (("client", ["-t", "ed25519"]), ("host", ["-t", "ed25519"]),
                           ("ca", ["-t", "ed25519"]), ("rsa", ["-t", "rsa", "-b", "2048"])):
            subprocess.run([KEYGEN, "-q", "-N", "", "-C", "fixture", "-f", str(d / name), *args],
                           env=env(), stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=30, check=True)
        subprocess.run([KEYGEN, "-q", "-s", str(d / "ca"), "-I", "fixture", "-n", user,
                        "-V", "-1m:+5m", str(d / "client.pub")], env=env(),
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=True)
        # Keep the certificate out of the client's automatic discovery path.
        certificate = (d / "client-cert.pub").read_text().strip()
        (d / "client-cert.pub").unlink()
        (d / "known_hosts").write_text("fixture.invalid " + (d / "host.pub").read_text())
        entries = d / "authorized_keys"
        conf = d / "sshd.conf"
        # StrictModes is off only because the disposable file lives under /tmp.
        conf.write_text(f"""HostKey {d}/host
PidFile {d}/pid
AuthorizedKeysFile {entries}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
UsePAM no
PermitRootLogin no
DisableForwarding yes
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
ForceCommand /bin/echo fixture-authenticated
AllowUsers {user}
LogLevel ERROR
""")

        def accepted(line, identity, zone):
            entries.write_text(line + "\n")
            entries.chmod(0o600)
            result = subprocess.run(
                [SSH, "-F", "/dev/null", "-o", f"ProxyCommand={SSHD} -i -e -f {conf}",
                 "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                 "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={d}/known_hosts",
                 "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                 "-i", str(d / identity), "-l", user, "fixture.invalid", "ignored"],
                env=env(zone), stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
            if result.returncode == 0:
                assert result.stdout == b"fixture-authenticated\n"
                return True
            assert result.returncode == 255, result.returncode
            return False

        def radar(line):
            result = subprocess.run([binary, "--json", "radar", "authorized-keys"], env=env(),
                                    input=line.encode() + b"\n", capture_output=True, timeout=12)
            assert result.returncode == 0 and not result.stderr
            report = json.loads(result.stdout)
            assert report["authorized"] is False and len(report["results"]) == 1
            return set(report["results"][0]["findings"])

        key = " ".join((d / "client.pub").read_text().split()[:2])
        rsa = " ".join((d / "rsa.pub").read_text().split()[:2])
        blob = key.split()[1]
        cases = [
            # (name, entry, finding expected, identity)
            ("bare key", key, None, "client"),
            ("leading blanks and comment", f" \t{key} note with spaces", None, "client"),
            ("RSA 2048", rsa, None, "rsa"),
            ("accented comment", f"{key} Jos\u00e9@laptop", None, "client"),
            ("accented command", f'command="echo \u00e9" {key}', None, "client"),
            ("30,000 character comment", f"{key} {'a' * 30000}", None, "client"),
            ("restrict", f"restrict {key}", None, "client"),
            ("case-insensitive options", f"ReStRiCt,No-PTY {key}", None, "client"),
            ("escaped quote and blanks", f'command="echo \\"a, b\\"",restrict {key}', None, "client"),
            ("any source", f'from="*" {key}', None, "client"),
            ("negated flags", f"no-agent-forwarding,no-port-forwarding,no-user-rc,no-x11-forwarding {key}", None, "client"),
            ("touch flags", f"no-touch-required,verify-required {key}", None, "client"),
            ("permit lists", f'permitopen="localhost:80",permitlisten="8080" {key}', None, "client"),
            ("environment", f'environment="A=b" {key}', None, "client"),
            ("future UTC expiry", f'expiry-time="{stamp(90 * 86400)}Z" {key}', None, "client"),
            ("near UTC expiry", f'expiry-time="{stamp(3600)}Z" {key}', "expires_within_30_days", "client"),
            ("past UTC expiry", f'expiry-time="{stamp(-60)}Z" {key}', "expired", "client"),
            ("past date expiry", f'expiry-time="{stamp(-3 * 86400, "%Y%m%d")}" {key}', "expired", "client"),
            ("earliest expiry wins", f'expiry-time="{stamp(90 * 86400)}Z",expiry-time="{stamp(-60)}Z" {key}', "expired", "client"),
            ("bad expiry", f'expiry-time="soon" {key}', "unusable_options", "client"),
            ("bad expiry length", f'expiry-time="2099123" {key}', "unusable_options", "client"),
            ("unknown option", f"fixture-unknown {key}", "unusable_options", "client"),
            ("trailing comma", f"restrict, {key}", None, "client"),
            ("empty comma slots", f",,restrict,,,pty,, {key}", None, "client"),
            ("only a comma", f", {key}", None, "client"),
            ("joined flags", f"restrictpty {key}", "unusable_options", "client"),
            ("joined value and flag", f'command="a"pty {key}', "unusable_options", "client"),
            ("flag with value", f'restrict="yes" {key}', "unusable_options", "client"),
            ("empty source", f'from="" {key}', "unusable_options", "client"),
            ("empty principals", f'principals="" {key}', "unusable_options", "client"),
            ("empty command", f'command="" {key}', None, "client"),
            ("tunnel number", f'tunnel="1" {key}', None, "client"),
            ("bracketed permit host", f'permitopen="[::1]:22" {key}', None, "client"),
            ("wildcard permit port", f'permitopen="localhost:*" {key}', None, "client"),
            ("numeric environment name", f'environment="1=b" {key}', None, "client"),
            ("leap second", f'expiry-time="20991231235961Z" {key}', None, "client"),
            ("day past month end", f'expiry-time="20990231Z" {key}', None, "client"),
            ("month out of range", f'expiry-time="20991301Z" {key}', "unusable_options", "client"),
            ("UTC suffix", f'expiry-time="20991231UTC" {key}', None, "client"),
            ("unquoted value", f"command=ls {key}", "unusable_options", "client"),
            ("repeated command", f'command="a",command="b" {key}', "unusable_options", "client"),
            ("repeated source", f'from="*",from="*" {key}', "unusable_options", "client"),
            ("negated restrict", f"no-restrict {key}", "unusable_options", "client"),
            ("unclosed quote", f'command="ls {key}', "malformed_entry", "client"),
            ("missing blob", "ssh-ed25519", "malformed_entry", "client"),
            ("truncated blob", key[:-12], "rejected_by_openssh", "client"),
            ("mismatched type", f"ssh-rsa {blob}", "rejected_by_openssh", "client"),
            ("certificate line", certificate, "unsupported_key_type", "client"),
        ]
        for name, line, expected, identity in cases:
            findings = radar(line)
            assert findings == ({expected} if expected else set()), (name, findings)
            refused = bool(findings & REFUSED)
            assert accepted(line, identity, "UTC") is not refused, (name, "sshd disagrees")
            print("PASS", name, flush=True)
        # Server-dependent values: some work and some do not, so no claim is made.
        outcomes = set()
        for option in ('permitopen="localhost:ssh"', 'permitopen="localhost:99999"',
                       'permitlisten="x"', 'tunnel="x"', 'environment="Ab"'):
            assert radar(f"{option} {key}") == {"option_value_unverified"}, option
            outcomes.add(accepted(f"{option} {key}", "client", "UTC"))
        assert outcomes == {True, False}
        print("PASS server-dependent option values stay unverified", flush=True)
        # The same entry really is accepted or refused depending on server zone.
        line = f'expiry-time="{stamp(3600)}" {key}'
        assert radar(line) == {"expiry_depends_on_server_time_zone"}
        assert accepted(line, "client", "UTC") and not accepted(line, "client", "Etc/GMT-14")
        print("PASS zone-dependent expiry", flush=True)
        print(f"{len(cases) + 1} CredentialRadar verdicts match isolated sshd; no network listener", flush=True)


if __name__ == "__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)))
