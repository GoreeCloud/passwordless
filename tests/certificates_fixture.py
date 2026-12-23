#!/usr/bin/env python3
"""Compare certificate verdicts with what the real sshd and ssh accept.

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
# A certificate with one of these must never be accepted.
UNUSABLE = {"expired", "not_yet_valid", "sha1_signature", "unsupported_critical_option",
            "rejected_by_openssh", "malformed_entry", "not_a_certificate"}


def setup(*args):
    subprocess.run([str(a) for a in args], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=True)


def main(binary):
    if os.getuid() == 0:
        raise RuntimeError("fixture must run as unprivileged user")
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", user):
        raise RuntimeError("unsupported fixture account")
    with tempfile.TemporaryDirectory(prefix="gc-pw-certs-") as directory:
        d = pathlib.Path(directory)
        for name in ("client", "host", "ca"):
            setup(KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", d / name)
        setup(KEYGEN, "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "fixture", "-f", d / "rsa-ca")
        public = {n: " ".join((d / f"{n}.pub").read_text().split()[:2]) for n in ("client", "host", "ca", "rsa-ca")}
        (d / "authorities").write_text(f"{public['ca']}\n{public['rsa-ca']}\n")
        (d / "authorized_keys").write_text(f"cert-authority {public['ca']}\ncert-authority {public['rsa-ca']}\n")
        (d / "client_keys").write_text(public["client"] + "\n")
        (d / "known_plain").write_text(f"{HOST} {public['host']}\n")
        (d / "known_ca").write_text(f"@cert-authority * {public['ca']}\n@cert-authority * {public['rsa-ca']}\n")

        def config(name, extra):
            path = d / name
            # StrictModes is off only because the disposable files live under /tmp.
            path.write_text(f"""HostKey {d}/host
PidFile {d}/pid
{extra}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin no
DisableForwarding yes
PermitTTY no
PermitUserRC no
AllowUsers {user}
LogLevel QUIET
""")
            return path

        # Two ways a server can trust a certificate authority for users.
        by_server = config("server.conf", f"TrustedUserCAKeys {d}/authorities\nAuthorizedKeysFile none")
        by_account = config("account.conf", f"AuthorizedKeysFile {d}/authorized_keys")
        with_host = config("host.conf", f"HostCertificate {d}/host-cert.pub\nAuthorizedKeysFile {d}/client_keys")

        def connect(conf, known, *options):
            result = subprocess.run(
                [SSH, "-F", "/dev/null", "-o", f"ProxyCommand={SSHD} -i -e -f {conf}",
                 "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                 "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", f"UserKnownHostsFile={d / known}",
                 "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=QUIET", "-o", "CheckHostIP=no",
                 *options, "-l", user, HOST, "/bin/true"],
                env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
            assert result.returncode in (0, 255), result.returncode
            return result.returncode == 0

        def radar(text):
            result = subprocess.run([binary, "--json", "radar", "certificates"], env=ENV, input=text.encode(),
                                    capture_output=True, timeout=12)
            assert result.returncode == 0 and not result.stderr
            for private in (HOST, user, "fixture", "SHA256"):
                assert f'"{private}'.encode() not in result.stdout and f"{private}@".encode() not in result.stdout
            report = json.loads(result.stdout)
            assert report["authorized"] is False and report["source"] == "untrusted_stdin_certificates"
            assert len(report["results"]) == 1
            entry = report["results"][0]
            return set(entry["findings"]), set(entry["advisories"])

        def issue(target, args, ca="ca", algorithm=None):
            # A plain copy keeps ssh from offering the bare key's certificate by name.
            setup(KEYGEN, "-q", "-s", d / ca, *(["-t", algorithm] if algorithm else []), "-I", "fixture", *args, d / f"{target}.pub")
            return (d / f"{target}-cert.pub").read_text()

        # OpenSSH 10.3 changed empty name lists and wildcards. Older versions are
        # checked exactly; results on newer ones are only printed.
        version = subprocess.run([SSH, "-V"], env=ENV, capture_output=True, timeout=12).stderr.decode()
        major, minor = map(int, re.match(r"OpenSSH_(\d+)\.(\d+)", version).groups())

        def before_10_3(expected):
            return expected if (major, minor) < (10, 3) else None

        now, none = ["-V", "-1m:+5m"], set()
        me, here = ["-n", user], ["-n", HOST]
        forged = "x\"\n        Valid: forever\n        Principals: (none)"
        open_, long_ = {"no_source_command_or_restrict_limit"}, {"valid_for_more_than_30_days"}
        users = [
            # (name, issue arguments, findings, advisories, trusted by server, trusted by account)
            ("short-lived", [*me, *now], none, open_, True, True),
            ("no permissions", [*me, *now, "-O", "clear"], none, none, True, True),
            ("fixed command", [*me, *now, "-O", "force-command=/bin/true"], none, none, True, True),
            ("other source address", [*me, *now, "-O", "source-address=192.0.2.0/24"], none, none, False, False),
            ("forged key ID", [*me, "-V", "-2m:-1m", "-I", forged], {"expired"}, open_, False, False),
            ("other name", ["-n", "someone-else", *now], none, open_, False, False),
            ("wildcard is literal for users", ["-n", "*", *now], none, open_, False, False),
            ("no names", now, {"no_names_listed"}, open_, False, before_10_3(True)),
            ("expired", [*me, "-V", "-2m:-1m"], {"expired"}, open_, False, False),
            ("not yet valid", [*me, "-V", "+5m:+6m"], {"not_yet_valid"}, open_, False, False),
            ("never expires", me, {"never_expires"}, open_, True, True),
            ("no start date", [*me, "-V", "always:+5m"], none, open_, True, True),
            ("no end date", [*me, "-V", "-1m:forever"], {"never_expires"}, open_, True, True),
            ("31 days", [*me, "-V", "-1m:+31d"], none, open_ | long_, True, True),
            ("unknown critical option", [*me, *now, "-O", "critical:other@fixture.invalid=1"],
             {"unsupported_critical_option"}, open_, False, False),
            ("unknown extension", [*me, *now, "-O", "extension:other@fixture.invalid=1"], none, open_, True, True),
        ]
        hosts = [
            # (name, issue arguments, findings, advisories, accepted by ssh)
            ("named host", [*here, *now], none, none, True),
            ("host pattern", ["-n", "*.invalid", *now], none, none, before_10_3(False)),
            ("every host", ["-n", "*", *now], {"matches_every_host"}, none, before_10_3(False)),
            ("other host", ["-n", "one.invalid", *now], none, none, False),
            ("host without names", now, {"no_names_listed"}, none, before_10_3(True)),
            ("expired host", [*here, "-V", "-2m:-1m"], {"expired"}, none, False),
            ("host not yet valid", [*here, "-V", "+5m:+6m"], {"not_yet_valid"}, none, False),
            ("host never expires", here, {"never_expires"}, none, True),
            ("host critical option", [*here, *now, "-O", "critical:other@fixture.invalid=1"],
             {"unsupported_critical_option"}, none, False),
        ]
        count = 0

        def check(name, text, findings, advisories, outcomes):
            nonlocal count
            found, advice = radar(text)
            assert (found, advice) == (findings, advisories), (name, found, advice)
            outcomes = list(outcomes)
            for expected, accepted in outcomes:
                assert not (accepted and found & UNUSABLE), (name, "usable certificate called unusable")
                # None: not known for this OpenSSH version, so only printed.
                assert expected is None or accepted is expected, (name, accepted)
            print("PASS", name, *(f"(this version: {'accepted' if a else 'refused'})" for e, a in outcomes if e is None), flush=True)
            count += 1

        def login():
            options = ("-i", str(d / "client"), "-o", f"CertificateFile={d}/client-cert.pub")
            return connect(by_server, "known_plain", *options), connect(by_account, "known_plain", *options)

        for name, args, findings, advisories, server, account in users:
            text = issue("client", args)
            check(name, text, findings, advisories, zip((server, account), login()))
        for ca, algorithm, name, findings, works in (
                ("rsa-ca", "rsa-sha2-512", "RSA authority", none, True),
                ("rsa-ca", "ssh-rsa", "SHA-1 signature", {"sha1_signature"}, False)):
            text = issue("client", [*me, *now], ca, algorithm)
            check(name, text, findings, open_, zip((works, works), login()))
        text = issue("client", [*me, *now])
        kind, blob, _ = text.split(None, 2)
        middle = len(blob) // 2
        damaged = f"{kind} {blob[:middle]}{'A' if blob[middle] != 'A' else 'B'}{blob[middle + 1:]}\n"
        (d / "client-cert.pub").write_text(damaged)
        check("changed after signing", damaged, {"rejected_by_openssh"}, none, zip((False, False), login()))
        (d / "client-cert.pub").write_text(public["client"] + "\n")
        check("bare key", public["client"] + "\n", {"not_a_certificate"}, none, zip((False, False), login()))

        for name, args, findings, advisories, works in hosts:
            text = issue("host", ["-h", *args])
            accepted = connect(with_host, "known_ca", "-i", str(d / "client"))
            check(name, text, findings, advisories, [(works, accepted)])
        print(f"{count} certificate verdicts match the real sshd and ssh; no network listener", flush=True)


if __name__ == "__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)))
