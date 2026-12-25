"""Per-operation confirmation; no original text or credentials enter notifications."""

import asyncio
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path

from shield.kernel import Denied


def _child_environment():
    return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def windows_dialog(summary, timeout):
    if (
        os.name != "nt"
        or type(timeout) not in {int, float}
        or not math.isfinite(timeout)
        or not 0 < timeout <= 60
    ):
        return None
    # The child closes normally first, leaving time to remove its tray icon.
    # An absolute monotonic deadline includes Python/Win32 startup overhead.
    child_deadline = time.monotonic() + timeout - min(0.25, timeout / 5)
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "shield.confirmation_ui",
                "--deadline",
                format(child_deadline, ".9f"),
            ],
            input=json.dumps(summary, ensure_ascii=False).encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            cwd=Path(__file__).resolve().parents[1],
            creationflags=subprocess.CREATE_NO_WINDOW,
            env=_child_environment(),
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError from None
    except OSError:
        return None
    if result.returncode != 0:
        return None
    answer = result.stdout.strip()
    if answer == b"timed_out":
        raise TimeoutError
    if answer == b"approved":
        return True
    return False if answer == b"cancelled" else None


class ConfirmationPrompt:
    def __init__(self, dialog=windows_dialog):
        self.dialog = dialog

    def ask(self, intent, *, timeout=30):
        if (
            intent.decision != "confirm"
            or type(timeout) not in {int, float}
            or not math.isfinite(timeout)
            or not 0 < timeout <= 60
        ):
            return False
        summary = (
            intent.session_notice()
            if getattr(intent, "session_grantable", False)
            else intent.notice()
        )
        try:
            return self.dialog(summary, timeout) is True
        except TimeoutError:
            return False


class ToolRestoreConfirmation:
    """Human-only default; injected dialogs are permitted only by test ingress."""

    def __init__(self, dialog=None):
        self.native_dialog = dialog is None
        self.dialog = windows_dialog if dialog is None else dialog

    async def ask(self, summary, *, deadline_seconds=30):
        from shield.confirmation_ui import tool_confirmation_message

        if type(deadline_seconds) not in {int, float} or not 0 < deadline_seconds <= 60:
            raise Denied("TOOL_RESTORE_CONFIRMATION_TIMEOUT")
        try:
            tool_confirmation_message(summary)
        except (ValueError, TypeError, KeyError):
            raise Denied("TOOL_RESTORE_CONFIRMATION_INVALID") from None
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(self.dialog, summary, deadline_seconds), timeout=deadline_seconds
            )
        except TimeoutError:
            raise Denied("TOOL_RESTORE_CONFIRMATION_TIMEOUT") from None
        except (OSError, ValueError, RuntimeError):
            raise Denied("TOOL_RESTORE_CONFIRMATION_NOT_COMPLETED") from None
        if result is False:
            raise Denied("TOOL_RESTORE_CONFIRMATION_REJECTED")
        if result is not True:
            raise Denied("TOOL_RESTORE_CONFIRMATION_NOT_COMPLETED")
        return True
