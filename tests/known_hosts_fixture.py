#!/usr/bin/env python3
"""Compare known_hosts verdicts with what the real ssh client accepts.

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

SSH = "/usr/bin/ssh"
SSHD = "/usr/sbin/sshd"
KEYGEN = "/usr/bin/ssh-keygen"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
HOST = "fixture.invalid"
# ssh must never accept a server because of an entry with one of these.
UNUSABLE = {"malformed_entry", "unsupported_key_type", "rejected_by_openssh"}


def setup(*args):
    subprocess.run([str(a) for a in args], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)


def main(binary):
    if os.getuid() == 0:
        raise RuntimeError("fixture must run as unprivileged user")
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", user):
        raise RuntimeError("unsupported fixture account")
    with tempfile.TemporaryDirectory(prefix="gc-pw-hosts-") as directory:
        d = pathlib.Path(directory)
        for name in ("client", "host", "other", "ca"):
            setup(KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", d / name)
        setup(KEYGEN, "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", d / "rsa")
        setup(KEYGEN, "-q", "-h", "-s", d / "ca", "-I", "fixture", "-n", HOST, "-V", "-1m:+5m", d / "host.pub")
        (d / "authorized_keys").write_text((d / "client.pub").read_text())

        def config(name, certificate):
            path = d / name
            # StrictModes is off only because the disposable files live under /tmp.
            path.write_text(f"""HostKey {d}/host
{f"HostCertificate {d}/host-cert.pub" if certificate else ""}
PidFile {d}/pid
AuthorizedKeysFile {d}/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
DisableForwarding yes
PermitTTY no
PermitUserRC no
ForceCommand /bin/echo fixture-authenticated
AllowUsers {user}
LogLevel ERROR
""")
            return path

        plain, certified = config("plain.conf", False), config("certified.conf", True)
        known = d / "known_hosts"

        def accepted(text, conf):
            known.write_text(text)
            known.chmod(0o600)
            result = subprocess.run(
                [SSH, "-F", "/dev/null", "-o", f"ProxyCommand={SSHD} -i -e -f {conf}",
                 "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                 "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", f"UserKnownHostsFile={known}",
                 "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "CheckHostIP=no",
                 "-i", str(d / "client"), "-l", user, HOST, "ignored"],
                env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
            assert result.returncode in (0, 255), result.returncode
            return result.returncode == 0

        def radar(text):
            result = subprocess.run([binary, "--json", "radar", "known-hosts"], env=ENV, input=text.encode(),
                                    capture_output=True, timeout=12)
            assert result.returncode == 0 and not result.stderr
            assert HOST.encode() not in result.stdout and b"fixture" not in result.stdout
            report = json.loads(result.stdout)
            assert report["authorized"] is False and report["source"] == "untrusted_stdin_known_hosts"
            return [set(r["findings"]) for r in report["results"]], [set(r["advisories"]) for r in report["results"]]

        def public(name):
            return " ".join((d / f"{name}.pub").read_text().split()[:2])

        key, other, ca, rsa = public("host"), public("other"), public("ca"), public("rsa")
        known.write_text(f"{HOST} {key}\n")
        setup(KEYGEN, "-q", "-H", "-f", known)
        hashed = known.read_text().strip()
        salt = hashed.split("|")[2]
        certificate = " ".join((d / "host-cert.pub").read_text().split()[:2])
        none = set()
        shown = {"host_names_not_hashed"}
        every, revoked, conflict = {"matches_every_host"}, {"key_also_marked_revoked"}, {"different_key_for_same_host"}
        authority = {"trusts_certificate_authority"}
        malformed, rejected = {"malformed_entry"}, {"rejected_by_openssh"}
        cases = [
            # (name, file text, findings per line, ssh accepts the server, server uses a certificate)
            ("plain name", f"{HOST} {key}", [none], True, False),
            ("blanks and accented comment", f" \t{HOST} \t {key} Jos\u00e9", [none], True, False),
            ("long comment", f"{HOST} {key} {'a' * 30000}", [none], True, False),
            ("name list", f"one.invalid,{HOST} {key}", [none], True, False),
            ("upper-case name", f"{HOST.upper()} {key}", [none], True, False),
            ("hashed name", hashed, [none], True, False),
            ("wildcard domain", f"*.invalid {key}", [none], True, False),
            ("any host", f"* {key}", [every], True, False),
            ("excluded host", f"!{HOST},* {key}", [every], False, False),
            ("other host", f"one.invalid {key}", [none], False, False),
            ("other port", f"[{HOST}]:2222 {key}", [none], False, False),
            ("wrong key", f"{HOST} {other}", [none], False, False),
            ("two keys for one host", f"{HOST} {other}\n{HOST} {key}", [conflict, conflict], True, False),
            ("two key types for one host", f"{HOST} {rsa}\n{HOST} {key}", [none, none], True, False),
            ("revoked", f"@revoked {HOST} {key}", [none], False, False),
            ("trusted and revoked", f"{HOST} {key}\n@revoked * {key}", [revoked, none], False, False),
            ("revoked for another host only", f"{HOST} {key}\n@revoked one.invalid {key}", [revoked, none], True, False),
            ("certificate authority", f"@cert-authority *.invalid {ca}", [authority], True, True),
            ("authority for any host", f"@cert-authority * {ca}", [authority | every], True, True),
            ("revoked authority", f"@cert-authority * {ca}\n@revoked * {ca}", [authority | every | revoked, none], False, True),
            ("authority without marker", f"{HOST} {ca}", [none], False, True),
            ("unknown marker", f"@trusted {HOST} {key}", [malformed], False, False),
            ("upper-case marker", f"@REVOKED {HOST} {key}", [malformed], False, False),
            ("two markers", f"@cert-authority @cert-authority {HOST} {ca}", [malformed], False, True),
            ("missing name", key, [malformed], False, False),
            ("missing key", HOST, [malformed], False, False),
            ("bad hash format", f"|1|{salt}|AAAA {key}", [malformed], False, False),
            ("unknown hash version", f"{hashed.replace('|1|', '|2|', 1)}", [malformed], False, False),
            ("truncated key", f"{HOST} {key[:-12]}", [rejected], False, False),
            ("mismatched type", f"{HOST} ssh-rsa {key.split()[1]}", [rejected], False, False),
            ("certificate instead of key", f"{HOST} {certificate}", [{"unsupported_key_type"}], False, True),
            ("bad line before a good one", f"@trusted {HOST} {key}\n{HOST} {key}", [malformed, none], True, False),
            ("bad hash before a good line", f"|1|{salt}|AAAA {key}\n{HOST} {key}", [malformed, none], True, False),
        ]
        for name, text, expected, works, uses_certificate in cases:
            findings, advisories = radar(text + "\n")
            assert findings == expected, (name, findings)
            for line, found, advice in zip(text.split("\n"), findings, advisories):
                if not found & UNUSABLE:
                    assert (shown <= advice) is ("|1|" not in line), (name, advice)
                    assert ("marked_revoked" in advice) is line.startswith("@revoked"), (name, advice)
            result = accepted(text + "\n", certified if uses_certificate else plain)
            assert result is works, (name, "ssh accepted" if result else "ssh refused")
            assert not (result and all(f & UNUSABLE for f in findings)), (name, "usable entry called unusable")
            print("PASS", name, flush=True)
        print(f"{len(cases)} known_hosts verdicts match the real ssh client; no network listener", flush=True)


if __name__ == "__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)))
