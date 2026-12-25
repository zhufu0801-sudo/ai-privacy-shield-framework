"""Reversible configuration of marked synthetic profiles only; no auth-file copying."""

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from shield.kernel import Denied


def _profile(path):
    path = Path(path).resolve()
    if path.drive.lower() != "d:" or not (path.parent / ".shield-synthetic-profile").is_file():
        raise Denied("SYNTHETIC_PROFILE_REQUIRED")
    if path.name not in {"claude-settings.json", "codex-config.json"}:
        raise Denied("CONFIG_FILE_NOT_ALLOWED")
    return path


def configure(path, provider, url):
    path = _profile(path)
    parsed = urlsplit(url)
    if (
        provider not in {"claude", "codex"}
        or parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise Denied("LOCAL_ENDPOINT_REQUIRED")
    backup = path.with_suffix(".shield-backup")
    if backup.exists() or path.stat().st_size > 16384:
        raise Denied("CONFIG_BACKUP_OR_SIZE")
    original = path.read_bytes()
    config = json.loads(original)
    # A minimal test profile; unknown fields may contain credentials and are not backed up.
    if (
        not isinstance(config, dict)
        or set(config) - {"theme"}
        or any(not isinstance(v, str) for v in config.values())
    ):
        raise Denied("CONFIG_CONTAINS_UNREVIEWED_FIELDS")
    config["shield_test"] = {"provider": provider, "url": url, "mode": "mock_only"}
    if provider == "claude":
        config["env"] = {"ANTHROPIC_BASE_URL": url}
    else:
        config["shield_test"]["websocket"] = False
    changed = json.dumps(config, ensure_ascii=False).encode()
    backup.write_text(
        json.dumps(
            {
                "original": base64.b64encode(original).decode(),
                "changed_hash": hashlib.sha256(changed).hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    path.write_bytes(changed)


def restore(path):
    path = _profile(path)
    backup = path.with_suffix(".shield-backup")
    state = json.loads(backup.read_text(encoding="utf-8"))
    if hashlib.sha256(path.read_bytes()).hexdigest() != state["changed_hash"]:
        raise Denied("CONFIG_CHANGED_SINCE_INSTALL")
    path.write_bytes(base64.b64decode(state["original"], validate=True))
    backup.unlink()
