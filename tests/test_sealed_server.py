"""Sealed storage and ledger lock on a server (no DPAPI). Skipped on Windows."""

import base64
import os
import subprocess
import sys

import pytest

from shield import sealed
from shield.kernel import Denied
from shield.ledger import Ledger

pytestmark = pytest.mark.skipif(os.name == "nt", reason="server only")


def key_line():
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    path = tmp_path / "seal-key"
    path.write_text(key_line() + "\n")
    path.chmod(0o600)
    monkeypatch.setenv("SHIELD_SEAL_KEY_FILE", str(path))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    return path


def test_round_trip_scope_and_tampering(tmp_path, key_file):
    path = tmp_path / "x"
    sealed.save(path, {"a": "株式会社"}, "one")
    raw = path.read_bytes()
    assert "株式会社".encode() not in raw and sealed.load(path, "one") == {"a": "株式会社"}
    with pytest.raises(Denied):
        sealed.load(path, "two")
    for index in (6, 10, 30, len(raw) - 1):
        path.write_bytes(raw[:index] + bytes([raw[index] ^ 1]) + raw[index + 1 :])
        with pytest.raises(Denied):
            sealed.load(path, "one")


def test_a_new_key_on_top_opens_old_files(tmp_path, key_file):
    path = tmp_path / "x"
    sealed.save(path, 1, "s")
    old = key_file.read_text()
    key_file.write_text(key_line() + "\n" + old)
    assert sealed.load(path, "s") == 1
    sealed.save(path, 2, "s")
    key_file.write_text(old)
    with pytest.raises(Denied):
        sealed.load(path, "s")


def test_key_file_must_be_private_and_valid(tmp_path, key_file, monkeypatch):
    key_file.chmod(0o640)
    with pytest.raises(Denied, match="SEAL_KEY_FILE_TOO_OPEN"):
        sealed.seal_keys()
    key_file.chmod(0o600)
    for bad in ("", "short", "!" * 44):
        key_file.write_text(bad)
        with pytest.raises(Denied, match="SEAL_KEY_INVALID"):
            sealed.seal_keys()
    monkeypatch.delenv("SHIELD_SEAL_KEY_FILE")
    with pytest.raises(Denied, match="SEAL_KEY_REQUIRED"):
        sealed.save(tmp_path / "y", 1, "s")
    assert not (tmp_path / "y").exists()


def test_two_processes_cannot_write_the_ledger_together(tmp_path, key_file):
    ledger = Ledger(tmp_path, "p", create=True)
    code = (
        "import sys;from shield.ledger import Ledger;from shield.kernel import Denied\n"
        "try: Ledger(sys.argv[1],'p').events();print('open')\n"
        "except Denied as e: print(e)"
    )

    def other():
        run = [sys.executable, "-c", code, str(tmp_path)]
        return subprocess.run(run, capture_output=True, text=True).stdout.strip()

    with ledger.transaction():
        assert other() == "LEDGER_BUSY"
    assert other() == "open"


def test_systemd_credential_is_used(tmp_path, monkeypatch):
    monkeypatch.delenv("SHIELD_SEAL_KEY_FILE", raising=False)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    path = tmp_path / "shield-seal-key"
    path.write_text(key_line())
    path.chmod(0o440)
    assert len(sealed.seal_keys()) == 1
    path.chmod(0o444)
    with pytest.raises(Denied, match="SEAL_KEY_FILE_TOO_OPEN"):
        sealed.seal_keys()
