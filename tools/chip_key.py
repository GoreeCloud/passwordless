#!/usr/bin/python3 -I
"""Create an SSH key inside a TPM 2.0 chip, or change its PIN.

    chip_key.py create LABEL [FOLDER]
    chip_key.py change-pin LABEL [FOLDER]

FOLDER defaults to ~/.tpm2_pkcs11, where ssh finds the key without extra settings.

The PIN is read at a hidden prompt and handed to the tpm2-pkcs11 library inside this
process. It never appears in a command line, which tpm2_ptool cannot avoid. Nothing is
stored in the chip: the folder holds a wrapped key that only this chip can use.
There is no PIN reset. Keep a separate recovery key for every server.
"""
import ctypes as c
import getpass
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys

KEYGEN, PTOOL = "/usr/bin/ssh-keygen", "/usr/bin/tpm2_ptool"
LIBRARIES = [pathlib.Path(f"/usr/lib/{arch}-linux-gnu/pkcs11/libtpm2_pkcs11.so") for arch in ("x86_64", "aarch64")]

# Names and values from the PKCS #11 2.40 standard.
UL = c.c_ulong
CKU_SO, CKU_USER = 0, 1
CKF_RW_SERIAL, CKF_TOKEN_INITIALIZED = 0x2 | 0x4, 0x400
CKM_EC_KEY_PAIR_GEN = 0x1040
CKA_TOKEN, CKA_PRIVATE, CKA_LABEL = 0x1, 0x2, 0x3
CKA_ID, CKA_SENSITIVE, CKA_SIGN, CKA_VERIFY, CKA_EC_PARAMS = 0x102, 0x103, 0x108, 0x10A, 0x180
P256 = bytes.fromhex("06082a8648ce3d030107")
WRONG_PIN = {0xA0: "wrong PIN", 0xA1: "wrong PIN", 0xA2: "wrong PIN length", 0xA4: "PIN locked"}


class Stop(Exception):
    pass


class TokenInfo(c.Structure):
    _fields_ = [("label", c.c_char * 32), ("maker", c.c_char * 32), ("model", c.c_char * 16), ("serial", c.c_char * 16),
                ("flags", UL), ("counts", UL * 10), ("versions", c.c_ubyte * 4), ("time", c.c_char * 16)]


class Attribute(c.Structure):
    _fields_ = [("type", UL), ("value", c.c_void_p), ("size", UL)]


class Mechanism(c.Structure):
    _fields_ = [("type", UL), ("value", c.c_void_p), ("size", UL)]


def attributes(**values):
    """Build a template and keep its buffers alive with it."""
    buffers = [c.create_string_buffer(v, len(v)) for v in values.values()]
    items = (Attribute * len(values))()
    for item, name, buffer in zip(items, values, buffers):
        item.type, item.value, item.size = globals()[name], c.cast(buffer, c.c_void_p), len(buffer)
    items.buffers = buffers
    return items


class Chip:
    """One use of the library. Leaving the block frees the chip's few key slots."""

    def __init__(self, library):
        self.lib, self.session = c.CDLL(str(library)), None
        self.call("C_Initialize", None)

    def call(self, name, *args):
        function = getattr(self.lib, name)
        function.restype = UL
        code = function(*args)
        if code:
            raise Stop(WRONG_PIN.get(code, f"the chip library refused {name[2:]} (code {code:#x})"))

    def slots(self):
        count = UL()
        self.call("C_GetSlotList", c.c_ubyte(1), None, c.byref(count))
        slots = (UL * count.value)()
        self.call("C_GetSlotList", c.c_ubyte(1), slots, c.byref(count))
        for slot in slots:
            info = TokenInfo()
            self.call("C_GetTokenInfo", UL(slot), c.byref(info))
            yield slot, info.flags & CKF_TOKEN_INITIALIZED, info.label.rstrip(b" ")

    def slot(self, label):
        found = [slot for slot, ready, name in self.slots() if ready and name == label]
        if len(found) != 1:
            raise Stop("no key with that label" if not found else "more than one key with that label")
        return found[0]

    def open(self, slot):
        self.session = UL()
        self.call("C_OpenSession", UL(slot), UL(CKF_RW_SERIAL), None, None, c.byref(self.session))

    def login(self, user, pin):
        self.call("C_Login", self.session, UL(user), pin, UL(len(pin)))

    def logout(self):
        self.call("C_Logout", self.session)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.lib.C_Finalize(None)


def ask(prompt):
    # getpass falls back to a visible prompt without a terminal, so refuse first.
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
    except OSError:
        raise Stop("a terminal is needed to type the PIN privately") from None
    return getpass.getpass(prompt).encode()


def new_pin(prompt):
    pin = ask(prompt)
    if not 6 <= len(pin) <= 32 or not all(33 <= b <= 126 for b in pin):
        raise Stop("use 6 to 32 letters, digits or symbols, without spaces")
    if len(set(pin)) < 3:
        raise Stop("that PIN is too easy to guess")
    if ask("Type it again: ") != pin:
        raise Stop("the two PINs do not match")
    return pin


def run(*args):
    result = subprocess.run([str(a) for a in args], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    if result.returncode:
        raise Stop(f"{pathlib.Path(args[0]).name} could not finish")
    return result.stdout.decode()


def private_folder(folder):
    """True for a real folder that belongs to this user and is closed to others."""
    info = folder.lstat()
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077


def create(library, folder, label):
    # Other tpm2-pkcs11 tools leave an empty folder behind. That one may be used.
    empty = folder.exists() and private_folder(folder) and not any(folder.iterdir())
    if not empty and (folder.exists() or folder.is_symlink()):
        raise Stop("the folder already exists; nothing was changed")
    pin = new_pin("New PIN: ")
    if empty:
        folder.rmdir()  # fails if anything was added meanwhile
    folder.mkdir(mode=0o700)
    try:
        # A parent key that is re-created on each use, so the chip stores nothing.
        run(PTOOL, "init", "--transient-parent", "tpm2-tools-ecc-default", "--path", folder)
        # The administrator PIN could reset the user PIN. It is random and forgotten,
        # so knowing the PIN is the only way to use the key.
        admin = secrets.token_hex(16).encode()
        with Chip(library) as chip:
            slot = next((s for s, ready, _ in chip.slots() if not ready), None)
            if slot is None:
                raise Stop("the chip library offered no empty slot")
            chip.call("C_InitToken", UL(slot), admin, UL(len(admin)), label.ljust(32))
        with Chip(library) as chip:
            chip.open(chip.slot(label))
            chip.login(CKU_SO, admin)
            chip.call("C_InitPIN", chip.session, pin, UL(len(pin)))
            chip.logout()
        with Chip(library) as chip:
            chip.open(chip.slot(label))
            chip.login(CKU_USER, pin)
            yes, key_id = b"\x01", secrets.token_bytes(8)
            public = attributes(CKA_TOKEN=yes, CKA_VERIFY=yes, CKA_EC_PARAMS=P256, CKA_ID=key_id, CKA_LABEL=label)
            private = attributes(CKA_TOKEN=yes, CKA_PRIVATE=yes, CKA_SENSITIVE=yes, CKA_SIGN=yes, CKA_ID=key_id, CKA_LABEL=label)
            chip.call("C_GenerateKeyPair", chip.session, c.byref(Mechanism(CKM_EC_KEY_PAIR_GEN, None, 0)),
                      public, UL(len(public)), private, UL(len(private)), c.byref(UL()), c.byref(UL()))
            chip.logout()
        for path in folder.iterdir():
            path.chmod(0o600)
        lines = run(KEYGEN, "-D", library).splitlines()
        if len(lines) != 1 or not lines[0].startswith("ecdsa-sha2-nistp256 "):
            raise Stop("the new key could not be read back")
        line = " ".join(lines[0].split()[:2]) + f" {label.decode()}\n"
        target = folder / "key.pub"
        target.write_text(line)
        target.chmod(0o644)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    print(f"Created. The public key is in {target}:\n{line}", end="")


def change_pin(library, folder, label):
    with Chip(library) as chip:
        slot = chip.slot(label)
        old = ask("Current PIN: ")
        if not old or len(old) > 128:
            raise Stop("wrong PIN length")
        chip.open(slot)
        chip.login(CKU_USER, old)  # check it before asking for a new one
        chip.logout()
    pin = new_pin("New PIN: ")
    with Chip(library) as chip:
        chip.open(chip.slot(label))
        chip.login(CKU_USER, old)
        chip.call("C_SetPIN", chip.session, old, UL(len(old)), pin, UL(len(pin)))
        chip.logout()
    print("PIN changed.")


def main(args):
    if os.getuid() == 0:
        raise Stop("run this as your normal user, not as root")
    if len(args) not in (2, 3) or args[0] not in ("create", "change-pin"):
        raise Stop("usage: chip_key.py create|change-pin LABEL [FOLDER]")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", args[1]):
        raise Stop("use a label of 1 to 32 letters, digits, dots, dashes or underscores")
    library = next((p for p in LIBRARIES if p.exists()), None)
    if library is None or not os.path.exists(PTOOL):
        raise Stop("install libtpm2-pkcs11-1 and libtpm2-pkcs11-tools first")
    folder = pathlib.Path(args[2] if len(args) == 3 else pathlib.Path.home() / ".tpm2_pkcs11").absolute()
    if args[0] == "change-pin":
        if not folder.exists():
            raise Stop("there is no key folder there")
        if not private_folder(folder):
            raise Stop("the key folder must be a private folder that you own")
    os.umask(0o077)
    os.environ["TPM2_PKCS11_STORE"] = str(folder)
    os.environ.setdefault("TPM2_PKCS11_LOG_LEVEL", "0")
    os.environ.setdefault("TSS2_LOG", "all+NONE")
    chip = os.environ.setdefault("TPM2_PKCS11_TCTI", "device:/dev/tpmrm0")
    os.environ["TPM2TOOLS_TCTI"] = chip
    (create if args[0] == "create" else change_pin)(library, folder, args[1].encode())


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Stop as problem:
        sys.exit(f"Stopped: {problem}")
    except (OSError, subprocess.SubprocessError) as problem:
        sys.exit(f"Stopped: {type(problem).__name__}")
    except KeyboardInterrupt:
        sys.exit("\nStopped: cancelled")
