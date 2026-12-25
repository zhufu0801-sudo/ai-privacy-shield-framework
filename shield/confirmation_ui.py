"""Native Windows notification-area icon and a metadata-only confirmation dialog.

A timed native dialog closes before the parent's hard deadline so tray cleanup can
run normally. No task execution, mappings, raw content, or network clients exist here.
"""

import argparse
import ctypes
import json
import math
import os
import re
import sys
import time
import unicodedata
from ctypes import wintypes
from pathlib import PureWindowsPath


def tool_confirmation_message(summary):
    """Accept only the trusted local-tool notice, never tool arguments or originals."""
    keys = {"kind", "operation", "tool_id", "tool", "target", "placeholders", "count"}
    if not isinstance(summary, dict) or set(summary) != keys or summary["kind"] != "tool_restore":
        raise ValueError("Invalid tool confirmation")
    if any(
        not isinstance(summary[key], str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", summary[key])
        for key in ("operation", "tool_id")
    ):
        raise ValueError("Invalid tool confirmation reference")
    if summary["tool"] not in {"Read", "Write", "Edit", "read_file", "write_file"}:
        raise ValueError("Invalid local tool")
    target = summary["target"]
    if (
        not isinstance(target, str)
        or not 1 <= len(target) <= 2048
        or PureWindowsPath(target).drive.lower() != "d:"
        or not PureWindowsPath(target).is_absolute()
        or any(unicodedata.category(char).startswith("C") for char in target)
    ):
        raise ValueError("Invalid target display")
    counts = summary["placeholders"]
    if not isinstance(counts, list) or len(counts) > 16 or type(summary["count"]) is not int:
        raise ValueError("Invalid placeholder summary")
    allowed = {
        "EMAIL",
        "PHONE",
        "CN_ID",
        "BANK_CARD",
        "USER_ID",
        "JP_IDENTITY",
        "USER_PATH",
        "HOST",
        "IP",
        "TERM",
        "ASSET",
    }
    seen = set()
    for item in counts:
        if (
            not isinstance(item, dict)
            or set(item) != {"type", "count"}
            or not isinstance(item["type"], str)
            or item["type"] not in allowed
            or item["type"] in seen
            or type(item["count"]) is not int
            or not 1 <= item["count"] <= 16384
        ):
            raise ValueError("Invalid placeholder summary")
        seen.add(item["type"])
    if summary["count"] != sum(item["count"] for item in counts):
        raise ValueError("Invalid placeholder total")
    types = "、".join(item["type"] + " × " + str(item["count"]) for item in counts) or "无（0）"
    return (
        "是否批准本次本地文件工具还原？\n\n工具："
        + summary["tool"]
        + "\n目标路径："
        + target
        + "\n将还原的占位符："
        + types
        + "\n合计："
        + str(summary["count"])
        + "\n操作编号："
        + summary["operation"]
        + "\n\n仅批准本次调用；超时按拒绝处理。此处不显示被还原的原值。"
    )


MCP_WHY = {
    "write": "AI 要调用一个可能改动数据的工具，是否允许？",
    "after_sensitive": "AI 读过保密资料之后，要调用一个联网的工具，是否允许？",
}


def mcp_confirmation_message(summary):
    """One tool call through the MCP proxy; names only, never what the arguments hold.
    "arguments" (optional) is the names of the arguments with their sizes, made by the
    proxy from letters, digits and a few signs only."""
    keys = {"kind", "operation", "server", "tool", "why"}
    shape = summary.get("arguments", "") if isinstance(summary, dict) else None
    if (
        not isinstance(summary, dict)
        or set(summary) - {"arguments"} != keys
        or not isinstance(shape, str)
        or not re.fullmatch(r"[A-Za-z0-9_., ()-]{0,300}", shape)
        or summary["kind"] != "mcp_tool"
        or summary["why"] not in MCP_WHY
        or any(
            not isinstance(summary[key], str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", summary[key])
            for key in ("operation", "server", "tool")
        )
    ):
        raise ValueError("Invalid MCP confirmation")
    return (
        MCP_WHY[summary["why"]]
        + "\n\n服务器："
        + summary["server"]
        + "\n工具："
        + summary["tool"]
        + ("\n参数（名字和长度）：" + shape if shape else "")
        + "\n操作编号："
        + summary["operation"]
        + "\n\n仅批准本次调用；超时按拒绝处理。此处不显示参数的内容。"
    )


def session_confirmation_message(summary):
    """Session-wide consent for one untrusted recipient; metadata only, fixed wording."""
    keys = {"kind", "operation", "recipient", "hours"}
    if (
        not isinstance(summary, dict)
        or set(summary) != keys
        or summary["kind"] != "session_recipient"
        or type(summary["hours"]) is not int
        or summary["hours"] != 8
        or any(
            not isinstance(summary[key], str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", summary[key])
            for key in ("operation", "recipient")
        )
    ):
        raise ValueError("Invalid session confirmation")
    return (
        "本会话允许把已脱敏的内容发给以下接收方吗？\n\n接收方："
        + summary["recipient"]
        + "\n有效期：本会话内最长 "
        + str(summary["hours"])
        + " 小时\n操作编号："
        + summary["operation"]
        + "\n\n批准后，本会话内发给该接收方的已脱敏内容不再逐轮询问。"
        "联网搜索、上传、MCP、写入、删除、占位符还原和机密级以上内容仍逐次确认。"
        "\n超时或选“否”只取消本次操作。此处不显示原文。"
    )


def show(*, self_test=False, deadline=None):
    if os.name != "nt":
        return 2
    if not self_test:
        now = time.monotonic()
        deadline = now + 29.75 if deadline is None else deadline
        if type(deadline) not in {int, float} or not math.isfinite(deadline) or deadline - now > 60:
            return 2
        if deadline <= now:
            print("timed_out")
            return 0
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.LoadIconW.restype = wintypes.HICON
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    if not self_test:
        # This optional Windows export is explicitly required by the experiment.
        # Never fall back to an unbounded dialog when the export is unavailable.
        try:
            timed_message_box = user32.MessageBoxTimeoutW
        except AttributeError:
            return 2
        timed_message_box.restype = ctypes.c_int
        timed_message_box.argtypes = [
            wintypes.HWND,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.UINT,
            wintypes.WORD,
            wintypes.DWORD,
        ]

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class Icon(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", wintypes.HICON),
        ]

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(Icon)]
    hwnd = user32.CreateWindowExW(
        0, "STATIC", "Privacy Shield", 0, 0, 0, 0, 0, None, None, None, None
    )
    if not hwnd:
        return 2
    icon = Icon()
    icon.cbSize, icon.hWnd, icon.uID, icon.uFlags = ctypes.sizeof(icon), hwnd, 1, 2 | 4
    icon.hIcon = user32.LoadIconW(None, ctypes.c_void_p(32512))
    icon.szTip = "AI 隐私盾：单次操作待确认"
    added = bool(shell32.Shell_NotifyIconW(0, ctypes.byref(icon)))
    try:
        if self_test:
            print(json.dumps({"hidden_window": True, "tray_icon": added, "dialog_opened": False}))
            return 0 if added else 2
        if not added:
            return 2
        summary = json.loads(sys.stdin.buffer.read(16384))
        if isinstance(summary, dict) and summary.get("kind") == "tool_restore":
            message = tool_confirmation_message(summary)
            title = "AI 隐私盾 · 工具还原确认"
            # Notifications can remain in OS history; no path or identifier belongs here.
            balloon = (
                "有 1 个工具还原待确认："
                + summary["tool"]
                + "，占位符 "
                + str(summary["count"])
                + " 处。"
            )
        elif isinstance(summary, dict) and summary.get("kind") == "mcp_tool":
            message = mcp_confirmation_message(summary)
            title = "AI 隐私盾 · 工具调用确认"
            balloon = "有 1 个工具调用待确认。"
        elif isinstance(summary, dict) and summary.get("kind") == "session_recipient":
            message = session_confirmation_message(summary)
            title = "AI 隐私盾 · 本会话授权"
            balloon = "有 1 个会话授权待确认。"
        else:
            if not isinstance(summary, dict) or set(summary) != {
                "operation",
                "decision",
                "recipient",
                "level",
                "reason",
                "coverage",
                "next_step",
            }:
                return 2
            if any(
                not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", v)
                for v in summary.values()
            ):
                return 2
            message = (
                "是否批准本次受保护操作？\n\n接收方："
                + summary["recipient"]
                + "\n密级："
                + summary["level"]
                + "\n原因："
                + summary["reason"]
                + "\n操作编号："
                + summary["operation"]
                + "\n\n超时将取消；此处不显示原文。"
            )
            title = "AI 隐私盾 · 单次确认"
            balloon = "有 1 个受保护操作待确认。"
        remaining_ms = int((deadline - time.monotonic()) * 1000)
        if remaining_ms <= 0:
            print("timed_out")
            return 0
        icon.uFlags |= 0x10 | 0x40  # NIF_INFO | NIF_REALTIME: drop stale queued balloons.
        icon.szInfoTitle = "AI 隐私盾 · 待确认"
        icon.szInfo = balloon
        icon.dwInfoFlags = 1
        shell32.Shell_NotifyIconW(1, ctypes.byref(icon))  # NIM_MODIFY
        flags = 4 | 0x20 | 0x100 | 0x40000 | 0x10000
        result = timed_message_box(hwnd, message, title, flags, 0, remaining_ms)
        if time.monotonic() >= deadline:
            result = 32000
        answer = {6: "approved", 7: "cancelled", 32000: "timed_out"}.get(result)
        if answer is None:
            return 2
        print(answer)
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        return 2
    finally:
        if added:
            shell32.Shell_NotifyIconW(2, ctypes.byref(icon))
        user32.DestroyWindow(hwnd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--deadline", type=float)
    options = parser.parse_args()
    raise SystemExit(show(self_test=options.self_test, deadline=options.deadline))
