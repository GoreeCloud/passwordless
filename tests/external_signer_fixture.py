#!/usr/bin/env python3
"""Enroll a P-256 key and answer a challenge with a signer other than OpenSSH.

Default: a temporary OpenSSL software key. With --tpm: a temporary key in the local
TPM's null hierarchy. That key cannot be exported, is never made persistent, and the
hierarchy's seed changes at every TPM reset. No owner or lockout authority is used.
"""
import base64
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

NAMESPACE = "goreecloud-passwordless-nonce-v1"
CERT_NAMESPACE = "goreecloud-passwordless-certflow-v1"
CURVE = b"nistp256"
KEY_TYPE = b"ecdsa-sha2-nistp256"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TPM2TOOLS_TCTI": "device:/dev/tpmrm0"}


def run(args, data=b"", ok=(0,)):
    result = subprocess.run([str(a) for a in args], input=data, env=ENV, capture_output=True, timeout=30)
    if result.returncode not in ok:
        raise RuntimeError(f"{pathlib.Path(str(args[0])).name} exited {result.returncode}")
    return result


def string(data):
    return struct.pack(">I", len(data)) + data


def mpint(number):
    return string(number.to_bytes(number.bit_length() // 8 + 1, "big"))


def der_integers(der):
    """Read SEQUENCE { INTEGER r, INTEGER s } with short lengths only."""
    assert der[0] == 0x30 and der[1] == len(der) - 2 < 0x80
    values, at = [], 2
    while at < len(der):
        assert der[at] == 0x02 and der[at + 1] < 0x80
        end = at + 2 + der[at + 1]
        values.append(int.from_bytes(der[at + 2:end], "big"))
        at = end
    assert len(values) == 2 and at == len(der)
    return values


class Software:
    label = "software key"

    def __init__(self, folder):
        self.folder, self.key = folder, folder / "key.pem"
        run(["/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.key])
        self.pem = folder / "public.pem"
        run(["/usr/bin/openssl", "ec", "-in", self.key, "-pubout", "-out", self.pem])

    def sign(self, message):
        return run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", self.key], message).stdout


class Tpm:
    label = "TPM key"

    def __init__(self, folder):
        self.folder, self.context = folder, folder / "key.ctx"
        run(["/usr/bin/tpm2_createprimary", "-Q", "-C", "n", "-g", "sha256", "-G", "ecc256:ecdsa-sha256",
             "-a", "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign", "-c", self.context])
        self.pem = folder / "public.pem"
        run(["/usr/bin/tpm2_readpublic", "-Q", "-c", self.context, "-f", "pem", "-o", self.pem])

    def sign(self, message):
        source, target = self.folder / "message", self.folder / "signature"
        source.write_bytes(message)
        run(["/usr/bin/tpm2_sign", "-Q", "-c", self.context, "-g", "sha256", "-s", "ecdsa", "-f", "plain", "-o", target, source])
        return target.read_bytes()


def public_blob(pem):
    der = run(["/usr/bin/openssl", "pkey", "-pubin", "-in", pem, "-outform", "DER"]).stdout
    # SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed point.
    point = der[-65:]
    assert len(der) == 91 and point[0] == 4
    return string(KEY_TYPE) + string(CURVE) + string(point)


def sshsig(signer, blob, message, namespace=NAMESPACE):
    """Build an OpenSSH signature file as described in PROTOCOL.sshsig."""
    fields = string(namespace.encode()) + string(b"") + string(b"sha512")
    r, s = der_integers(signer.sign(b"SSHSIG" + fields + string(hashlib.sha512(message).digest())))
    signature = string(KEY_TYPE) + string(mpint(r) + mpint(s))
    body = base64.b64encode(b"SSHSIG" + struct.pack(">I", 1) + string(blob) + fields + string(signature)).decode()
    lines = "\n".join(re.findall(".{1,70}", body))
    return f"-----BEGIN SSH SIGNATURE-----\n{lines}\n-----END SSH SIGNATURE-----\n".encode()


def main(binary, backend):
    with tempfile.TemporaryDirectory(prefix="gc-pw-signer-") as directory:
        d = pathlib.Path(directory)
        store = d / "registry"
        store.mkdir(mode=0o700)

        def tool(*args, data=b"", code=0):
            result = run([binary, "--json", *args], data, (0, 2))
            answer = json.loads(result.stdout)
            assert result.returncode == code and not result.stderr, (args[:2], answer["status"])
            return answer

        signer = backend(d)
        blob = public_blob(signer.pem)
        public = KEY_TYPE + b" " + base64.b64encode(blob) + b"\n"
        device = next(v for k, v in tool("device", "enroll", store, data=public).items()
                      if isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v))
        session = "a" * 64
        for attempt in range(4):
            nonce = tool("nonce", "issue", store, device, session, "120")["challenge"]
            message = f"device={device}\nsession={session}\nnonce={nonce}\n".encode()
            good = sshsig(signer, blob, message)
            if attempt == 3:
                wrong = sshsig(signer, blob, message.replace(b"session=a", b"session=b"))
                answer = tool("nonce", "verify", store, device, session, data=wrong, code=2)
                assert answer["status"] == "signature_rejected"
                continue
            assert tool("nonce", "verify", store, device, session, data=good)["authorized"] is False
            answer = tool("nonce", "verify", store, device, session, data=good, code=2)
            assert answer["status"] == "challenge_not_active"
        # A short-lived certificate for the same key, from a disposable authority.
        policy, trust, successor = d / "policy", d / "trust", d / "successor"
        for folder in (policy, trust, successor):
            folder.mkdir(mode=0o700)
        template = run([binary, "policy", "default"]).stdout
        tool("policy", "save", policy, data=template)
        issued = tool("signer", "fixture", policy, "fixture", "300", data=public)
        certificate = base64.b64decode(issued["certificate"].split()[1])
        tool("trust", "anchor", trust, "fixture", data=issued["ca_public_key"].encode() + b"\n")
        krl = d / "empty.krl"
        run(["/usr/bin/ssh-keygen", "-q", "-k", "-f", krl, "/dev/null"])
        tool("trust", "krl", trust, data=krl.read_bytes())

        def certified(folder, code):
            answer = tool("certflow", "issue", store, folder, device, session, "fixture", "60")
            text = (f"device={device}\nsession={session}\nnonce={answer['challenge']}\n"
                    f"trust={answer['trust_snapshot']}\n").encode()
            signature = sshsig(signer, certificate, text, CERT_NAMESPACE)
            return tool("certflow", "verify", store, folder, device, session, "fixture", data=signature, code=code)

        assert certified(trust, 0)["authorized"] is False
        digest = tool("trust", "revision", trust, "fixture")["digest"]
        tool("trust", "successor", trust, successor, "fixture", digest, data=public)
        assert certified(successor, 2)["authorized"] is False
        tool("device", "revoke", store, device)
        assert tool("nonce", "issue", store, device, session, "60", code=2)["status"] == "device_revoked"
        print(f"PASS: {signer.label} enrolled, 3 challenges and 1 certificate challenge answered; replay, altered message, revoked certificate and revoked device refused")


if __name__ == "__main__":
    options = sys.argv[2:]
    if options not in ([], ["--tpm"]):
        raise SystemExit("usage: external_signer_fixture.py BINARY [--tpm]")
    main(str(pathlib.Path(sys.argv[1]).resolve(strict=True)), Tpm if options else Software)
