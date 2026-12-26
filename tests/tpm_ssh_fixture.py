#!/usr/bin/env python3
"""Real SSH logins with a chip key made by tools/chip_key.py, through sshd on pipes.

Usage: tpm_ssh_fixture.py BINARY [--emulated TCTI]

Needs tpm2-tools, libtpm2-pkcs11-1 and libtpm2-pkcs11-tools. The default TCTI is the
local chip. The parent key is re-created on each use, so nothing is stored in the chip,
and the wrapped key is deleted with the temporary folder. With --emulated, the test also
enters a wrong PIN and clears the chip, so never point it at a real one.
"""
import json
import os
import pathlib
import pty
import pwd
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time

SSH, SSHD, KEYGEN = "/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/ssh-keygen"
PTOOL = "/usr/bin/tpm2_ptool"
TOOL = pathlib.Path(__file__).resolve().parent.parent / "tools/chip_key.py"
LIBRARIES = [pathlib.Path(f"/usr/lib/{arch}-linux-gnu/pkcs11/libtpm2_pkcs11.so") for arch in ("x86_64", "aarch64")]


class Watch:
    """Look for a secret in every visible command line while a block runs."""

    def __init__(self, secret):
        self.secret, self.seen, self.active = secret.encode(), False, True
        self.thread = threading.Thread(target=self.scan)

    def scan(self):
        while self.active:
            for path in pathlib.Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    self.seen |= self.secret in path.read_bytes()
                except OSError:
                    pass

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.active = False
        self.thread.join()


def typed(env, answers, *args):
    """Run the tool on a terminal, answering one prompt at a time."""
    pid, terminal = pty.fork()
    if pid == 0:
        os.execve("/usr/bin/python3", ["python3", "-I", "-B", str(TOOL), *map(str, args)], env)
    output, answered, answers = b"", 0, list(answers)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if not select.select([terminal], [], [], 1)[0]:
            continue
        try:
            data = os.read(terminal, 4096)
        except OSError:
            break
        if not data:
            break
        output += data
        if output[answered:].endswith(b": ") and answers:
            answered = len(output)
            # Wait for getpass to turn echo off before typing.
            time.sleep(0.2)
            os.write(terminal, answers.pop(0).encode() + b"\n")
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(terminal)
    return code, output.decode()


def main(binary, tcti, emulated):
    if os.getuid() == 0:
        raise RuntimeError("fixture must run as unprivileged user")
    user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", user):
        raise RuntimeError("unsupported fixture account")
    library = str(next(p for p in LIBRARIES if p.exists()))
    with tempfile.TemporaryDirectory(prefix="gc-pw-tpmssh-") as directory:
        d = pathlib.Path(directory)
        store, pin_file, askpass = d / "store", d / "pin", d / "askpass"
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC", "HOME": str(d),
               "TPM2TOOLS_TCTI": tcti, "TPM2_PKCS11_TCTI": tcti, "TPM2_PKCS11_STORE": str(store),
               "TPM2_PKCS11_LOG_LEVEL": "0", "TSS2_LOG": "all+NONE",
               "DISPLAY": "none", "SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force"}
        if emulated and "DBUS_SESSION_BUS_ADDRESS" in os.environ:
            env["DBUS_SESSION_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]

        def run(*args, data=b""):
            return subprocess.run([str(a) for a in args], env=env, input=data, capture_output=True, timeout=60)

        def need(*args, data=b""):
            result = run(*args, data=data)
            if result.returncode:
                raise RuntimeError(f"setup failed: {pathlib.Path(str(args[0])).name} {args[1]}")
            return result.stdout

        def stored():
            return need("/usr/bin/tpm2_getcap", "handles-persistent")

        before = stored()
        pin, wrong, changed = (secrets.token_hex(8) for _ in range(3))
        askpass.write_text(f"#!/bin/sh\nexec /bin/cat '{pin_file}'\n")
        askpass.chmod(0o700)
        pin_file.write_text(pin + "\n")
        checks = 0

        def refused(name, reason, answers, *args):
            nonlocal checks
            code, output = typed(env, answers, *args)
            assert code == 1 and f"Stopped: {reason}" in output, (name, code, output[-200:])
            assert not any(a and a in output for a in answers), (name, "typed PIN was shown")
            print("PASS", name, flush=True)
            checks += 1

        refused("PINs that differ", "the two PINs do not match", [pin, wrong], "create", "fixture", store)
        refused("short PIN", "use 6 to 32", ["12345"], "create", "fixture", store)
        refused("repeated PIN", "that PIN is too easy", ["11111111"], "create", "fixture", store)
        refused("unsafe label", "use a label", [], "create", "a b", store)
        refused("missing key folder", "there is no key folder", [], "change-pin", "fixture", store)
        assert not store.exists(), "a refused request left a folder"
        no_terminal = subprocess.run([sys.executable, "-I", "-B", str(TOOL), "create", "fixture", str(store)], env=env, input=pin.encode() * 2,
                                     capture_output=True, timeout=30, start_new_session=True)
        assert no_terminal.returncode == 1 and b"a terminal is needed" in no_terminal.stderr and not store.exists()
        # An empty folder is accepted only when it is private and not a link.
        store.mkdir(mode=0o755)
        store.chmod(0o755)
        refused("empty folder open to others", "the folder already exists", [], "create", "fixture", store)
        store.chmod(0o700)
        link = d / "link"
        link.symlink_to(store)
        refused("link to an empty folder", "the folder already exists", [], "create", "fixture", link)
        refused("PINs that differ for an empty folder", "the two PINs do not match", [pin, wrong], "create", "fixture", store)
        assert store.is_dir() and not any(store.iterdir()), "a refused request changed the empty folder"
        with Watch(pin) as watch:
            code, output = typed(env, [pin, pin], "create", "fixture", store)
        assert code == 0 and not watch.seen, ("create", code, watch.seen, output[-300:])
        assert pin not in output, "typed PIN was shown"
        print("PASS key created; PIN not shown and not in any command line", flush=True)
        checks += 2
        assert all(p.stat().st_mode & 0o777 == (0o644 if p.name == "key.pub" else 0o600) for p in store.iterdir())
        assert store.stat().st_mode & 0o777 == 0o700
        refused("folder that already exists", "the folder already exists", [], "create", "fixture", store)
        refused("unknown label", "no key with that label", [], "change-pin", "other", store)
        store.chmod(0o755)
        refused("folder open to others", "the key folder must be a private folder", [], "change-pin", "fixture", store)
        store.chmod(0o700)
        lines = need(KEYGEN, "-D", library).decode().splitlines()
        assert len(lines) == 1 and lines[0].startswith("ecdsa-sha2-nistp256 "), "one P-256 chip key expected"
        public = " ".join(lines[0].split()[:2]) + "\n"
        assert (store / "key.pub").read_text() == public.strip() + " fixture\n"
        assert not any(b"PRIVATE KEY" in p.read_bytes() for p in store.iterdir() if p.is_file())
        (d / "chip.pub").write_text(public)

        for name in ("host", "other"):
            need(KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", d / name)
        (d / "known_hosts").write_text("fixture.invalid " + (d / "host.pub").read_text())
        (d / "ssh.conf").write_bytes(need(binary, "ssh", "profile"))
        (d / "ssh.conf").chmod(0o600)
        policy = d / "policy"
        policy.mkdir(mode=0o700)
        need(binary, "policy", "save", policy, data=need(binary, "policy", "default"))
        issued = json.loads(need(binary, "--json", "signer", "fixture", policy, user, "300", data=public.encode()))
        (d / "ca.pub").write_text(issued["ca_public_key"] + "\n")
        (d / "chip-cert.pub").write_text(issued["certificate"] + "\n")

        def revoke(source):
            (d / "revoked").unlink(missing_ok=True)
            need(KEYGEN, "-q", "-k", "-f", d / "revoked", source)

        def config(name, trust):
            # StrictModes is off only because the disposable files live under /tmp.
            (d / name).write_text(f"""HostKey {d}/host
PidFile {d}/pid
{trust}
RevokedKeys {d}/revoked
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
LogLevel QUIET
""")
            return d / name

        by_certificate = config("certificate.conf", f"TrustedUserCAKeys {d}/ca.pub\nAuthorizedKeysFile none")
        by_key = config("key.conf", f"AuthorizedKeysFile {d}/authorized_keys")
        (d / "authorized_keys").write_text(f"restrict,pty {public}")
        revoke("/dev/null")
        count = 0

        def login(name, expected, conf, *options, chip=True):
            nonlocal count
            # IdentitiesOnly in the strict profile ignores chip keys that are not named.
            provider = ["-o", f"PKCS11Provider={library}", "-i", str(d / "chip.pub")] if chip else []
            # The strict profile sets BatchMode, which would also refuse the PIN prompt.
            result = run(SSH, "-F", d / "ssh.conf", "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1",
                         "-o", f"ProxyCommand={SSHD} -i -e -f {conf}", "-o", "LogLevel=QUIET",
                         "-o", f"UserKnownHostsFile={d}/known_hosts", *provider, *options, "-l", user, "fixture.invalid", "ignored")
            accepted = result.returncode == 0 and result.stdout == b"fixture-authenticated\n"
            assert accepted or (result.returncode == 255 and not result.stdout), (name, result.returncode)
            assert accepted is expected, (name, "accepted" if accepted else "refused")
            print("PASS", name, flush=True)
            count += 1

        certificate = ("-o", f"CertificateFile={d}/chip-cert.pub")
        login("chip key with a short-lived certificate", True, by_certificate, *certificate)
        login("chip key without its certificate", False, by_certificate)
        login("certificate with another private key", False, by_certificate, *certificate, "-i", str(d / "other"), chip=False)
        login("chip key listed in authorized_keys", True, by_key)
        login("chip key that was not named", False, by_key, "-o", f"PKCS11Provider={library}", chip=False)
        if emulated:
            # A wrong PIN counts toward the chip's lockout, so never on a real chip.
            pin_file.write_text(wrong + "\n")
            login("wrong PIN", False, by_key)
            pin_file.write_text(pin + "\n")
            login("correct PIN after a wrong one", True, by_key)
            refused("PIN change with a wrong PIN", "wrong PIN", [wrong], "change-pin", "fixture", store)
        with Watch(changed) as watch:
            code, output = typed(env, [pin, changed, changed], "change-pin", "fixture", store)
        assert code == 0 and "PIN changed." in output and not watch.seen and changed not in output, ("change-pin", code, output[-200:])
        if emulated:
            login("old PIN after a change", False, by_key)
        pin_file.write_text(changed + "\n")
        if emulated:
            # The emulated chip locks after three wrong PINs, which were just used up.
            assert re.search(rb"inLockout:\s+1", need("/usr/bin/tpm2_getcap", "properties-variable")), "lockout expected"
            login("correct PIN while the chip is locked", False, by_key)
            need("/usr/bin/tpm2_dictionarylockout", "--clear-lockout")
        login("new PIN after a change", True, by_key)
        revoke(d / "chip.pub")
        login("revoked chip key", False, by_key)
        login("certificate for a revoked chip key", False, by_certificate, *certificate)
        revoke("/dev/null")
        # The folder alone is useless: without the chip it cannot sign.
        chip = env["TPM2_PKCS11_TCTI"]
        env["TPM2_PKCS11_TCTI"] = "device:/dev/null"
        login("copied key folder without the chip", False, by_key)
        env["TPM2_PKCS11_TCTI"] = chip
        assert stored() == before, "the chip's stored keys changed"
        if emulated:
            # The key above used an empty folder. Also create one where none exists.
            fresh = d / "fresh"
            code, output = typed(env, [pin, pin], "create", "fixture", fresh)
            assert code == 0 and (fresh / "key.pub").read_text() != (store / "key.pub").read_text(), ("fresh", code, output[-200:])
            checks += 1
            # Prove that the watch works: tpm2_ptool does expose a PIN this way.
            leaky = d / "leaky"
            leaky.mkdir(mode=0o700)
            need(PTOOL, "init", "--transient-parent", "tpm2-tools-ecc-default", "--path", leaky)
            with Watch(wrong) as watch:
                need(PTOOL, "addtoken", "--pid", "1", "--sopin", "fixture", "--userpin", wrong, "--label", "x", "--path", leaky)
            assert watch.seen, "the command-line watch missed a known leak"
            checks += 1
            need("/usr/bin/tpm2_clear", "-c", "p")
            login("chip key after the chip is cleared", False, by_key)
            with (d / "authorized_keys").open("a") as keys:
                keys.write("restrict,pty " + (d / "other.pub").read_text())
            login("separate recovery key after the chip is cleared", True, by_key, "-i", str(d / "other"), chip=False)
        shutil.rmtree(store)
        print(f"{count} chip-key SSH logins and {checks} chip_key.py checks behaved as expected; "
              "no stored chip keys changed; no network listener", flush=True)


if __name__ == "__main__":
    options = sys.argv[2:]
    if options and (len(options) != 2 or options[0] != "--emulated" or options[1].startswith("device")):
        raise SystemExit("usage: tpm_ssh_fixture.py BINARY [--emulated TCTI]")
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)), options[1] if options else "device:/dev/tpmrm0", bool(options))
