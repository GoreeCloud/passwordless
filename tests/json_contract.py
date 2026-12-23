#!/usr/bin/env python3
"""Standard-library JSON CLI contract smoke tests; no live trust or key data."""
import json
import pathlib
import subprocess
import sys
import tempfile


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, f"duplicate JSON field: {key}"
        result[key] = value
    return result


def reject_constant(value):
    raise AssertionError(f"nonstandard JSON constant: {value}")


def run(binary, cwd, args, payload=b"", code=None):
    result = subprocess.run([binary, "--json", *args], input=payload,
                            capture_output=True, cwd=cwd, timeout=10)
    assert result.returncode in (0, 2), (args, result.returncode)
    if code is not None:
        assert result.returncode == code, (args, result.returncode)
    assert not result.stderr, (args, "unexpected stderr")
    assert b"gc-test-private-sentinel" not in result.stdout, (args, "input echoed")
    data = json.loads(result.stdout, object_pairs_hook=unique_object,
                      parse_constant=reject_constant)
    assert isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1
    if "authorized" in data:
        assert data["authorized"] is False
    if result.returncode == 2:
        assert data["authorized"] is False and isinstance(data["status"], str)
    return result.returncode, data


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="gc-pw-json-contract-") as cwd:
        _, capabilities = run(binary, cwd, ["capabilities"], code=0)
        forms = capabilities["implemented"]
        assert len(forms) == len(set(forms)) == 75
        success = {"status", "doctor", "capabilities", "audit ssh-config",
                   "migrate --dry-run", "policy default", "proof challenge", "ssh profile",
                   "radar authorized-keys", "radar known-hosts", "radar certificates"}
        for form in forms:
            args = [("gc-test-private-sentinel" if token.isupper() else token)
                    for token in form.split()]
            code, data = run(binary, cwd, args, b"gc-test-private-sentinel", 0 if form in success else 2)
            assert data.get("status") != "invalid_command_or_arguments", (form, "advertised form not dispatched")
            _, error = run(binary, cwd, args + ["gc-test-private-sentinel"], code=2)
            assert error == {"schema": 1, "status": "invalid_command_or_arguments", "authorized": False}
        paths = ["gc-test-private-sentinel"]
        readers = [
            ["device", "enroll", *paths],
            ["nonce", "verify", *paths, "a"*64, "fixture"],
            ["policy", "save", *paths],
            ["proof", "verify"],
            ["policy", "check"],
            ["device", "inspect"],
            ["cert", "inspect"],
            ["audit", "ssh-config"],
            ["migrate", "--dry-run"],
        ]
        for args in readers:
            for payload in (b"gc-test-private-sentinel\x00", b"\xff", b"x"*65537):
                _, error = run(binary, cwd, args, payload, 2)
                assert error == {"schema": 1, "status": "invalid_bounded_input", "authorized": False}
        for payload in (b"gc-test-private-sentinel\x00", b"\xff", b"x"*65537):
            _, error = run(binary, cwd, ["radar", "compare-keys"], payload, 2)
            assert error == {"schema": 1, "status": "invalid_authorized_keys_input",
                             "trusted": False, "authorized": False}
            for kind in ("authorized-keys", "known-hosts", "certificates"):
                _, error = run(binary, cwd, ["radar", kind], payload, 2)
                assert error == {"schema": 1, "status": f"invalid_{kind.replace('-', '_')}_input",
                                 "trusted": False, "authorized": False}
        _, error = run(binary, cwd, [b"\xff"], code=2)
        assert error == {"schema": 1, "status": "invalid_argument_encoding", "authorized": False}
        assert not list(pathlib.Path(cwd).iterdir()), "unexpected fixture writes"
    print("PASS: 75 advertised dispatches, 75 extra-argument refusals, 39 bounded-input refusals, 1 encoding refusal")


if __name__ == "__main__":
    main()
