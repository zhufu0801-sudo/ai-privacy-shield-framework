"""Sealed storage. Windows: current-user DPAPI. Elsewhere (server, 2026-12-23): AES-256-GCM
with a key file that only the service account can read. No plaintext fallback anywhere.

Key file: SHIELD_SEAL_KEY_FILE, or "shield-seal-key" among the systemd credentials. One key per
line (32 bytes, URL-safe base64); the first seals, all of them open, so a key can be replaced by
putting a new line on top. Losing the file means losing the ledger: keep a copy elsewhere.
"""

import base64
import binascii
import ctypes
import json
import os
import secrets
import stat
from ctypes import wintypes
from pathlib import Path

from shield.kernel import Denied


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def seal_keys():
    name, others = os.environ.get("SHIELD_SEAL_KEY_FILE", ""), 0o077
    if not name and os.environ.get("CREDENTIALS_DIRECTORY"):
        name = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "shield-seal-key")
        # systemd lets the service read its copy through an access list, which shows as a
        # group bit; the folder itself is open to this service only.
        others = 0o037
    if not name:
        raise Denied("SEAL_KEY_REQUIRED")
    try:
        with open(name, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & others:
                raise Denied("SEAL_KEY_FILE_TOO_OPEN")
            if info.st_uid not in {0, os.geteuid()}:
                raise Denied("SEAL_KEY_FILE_OWNER")
            lines = handle.read(4096).split()
    except OSError:
        raise Denied("SEAL_KEY_REQUIRED") from None
    try:
        keys = [base64.b64decode(line, altchars=b"-_", validate=True) for line in lines]
    except (binascii.Error, ValueError):
        raise Denied("SEAL_KEY_INVALID") from None
    if not keys or any(len(key) != 32 for key in keys):
        raise Denied("SEAL_KEY_INVALID")
    return keys


def _file_key_crypt(data, scope, decrypt):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    def cipher(key, salt):
        # A key of its own for every write, so random nonces never run out.
        return AESGCM(HKDF(hashes.SHA256(), 32, salt, b"privacy-shield-seal\0" + scope).derive(key))

    if not decrypt:
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        return b"G1" + salt + nonce + cipher(seal_keys()[0], salt).encrypt(nonce, data, scope)
    if len(data) < 46 or data[:2] != b"G1":
        raise Denied("SEALED_STATE_INVALID_OR_UNAVAILABLE")
    for key in seal_keys():
        try:
            return cipher(key, data[2:18]).decrypt(data[18:30], data[30:], scope)
        except InvalidTag:
            continue
    raise Denied("SEALED_STATE_INVALID_OR_UNAVAILABLE")


def crypt(data: bytes, scope: bytes, *, decrypt=False):
    if os.name != "nt":
        return _file_key_crypt(data, scope, decrypt)
    api, kernel = ctypes.WinDLL("crypt32", use_last_error=True), ctypes.WinDLL("kernel32")
    input_buffer = ctypes.create_string_buffer(data)
    entropy_buffer = ctypes.create_string_buffer(scope)
    incoming = Blob(len(data), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    entropy = Blob(len(scope), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    outgoing = Blob()
    function = api.CryptUnprotectData if decrypt else api.CryptProtectData
    function.argtypes = [
        ctypes.POINTER(Blob),
        ctypes.c_void_p,
        ctypes.POINTER(Blob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(Blob),
    ]
    function.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if not function(
        ctypes.byref(incoming), None, ctypes.byref(entropy), None, None, 1, ctypes.byref(outgoing)
    ):
        raise Denied("SEALED_STATE_INVALID_OR_UNAVAILABLE")
    try:
        return ctypes.string_at(outgoing.data, outgoing.size)
    finally:
        ctypes.memset(outgoing.data, 0, outgoing.size)
        kernel.LocalFree(outgoing.data)


def save(path: Path, value, scope: str):
    path = Path(path).resolve()
    if os.name == "nt" and path.drive.upper() != "D:":
        raise Denied("D_DRIVE_STATE_REQUIRED")
    plaintext = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    sealed = b"PSDP1" + crypt(plaintext, scope.encode())
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(sealed)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load(path: Path, scope: str):
    try:
        if path.stat().st_size > 16 * 1024 * 1024:
            raise Denied("SEALED_STATE_LIMIT")
        data = path.read_bytes()
        if not data.startswith(b"PSDP1"):
            raise Denied("SEALED_STATE_INVALID")
        return json.loads(crypt(data[5:], scope.encode(), decrypt=True))
    except (OSError, ValueError):
        raise Denied("SEALED_STATE_MISSING_OR_INVALID") from None
