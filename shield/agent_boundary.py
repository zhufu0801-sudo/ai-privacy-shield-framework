"""Declarative agent restrictions and synthetic download quarantine; no browser auth import."""

import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

from shield.kernel import Denied, Level, digest


class AgentBoundary:
    def __init__(self, profile, *, clock=time.monotonic):
        self.profile, self.clock = Path(profile).resolve(), clock
        if self.profile.drive.lower() != "d:":
            raise Denied("D_PROFILE_REQUIRED")
        self.profile.mkdir(parents=True, exist_ok=True)
        self.grants = {}

    def grant_site(self, origin, purpose, *, expires):
        parsed = urlsplit(origin)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.username
            or parsed.password
            or parsed.path
            or purpose not in {"read", "send"}
            or not self.clock() < expires <= self.clock() + 3600
        ):
            raise Denied("TEST_SITE_REQUIRED")
        token = secrets.token_hex(16)
        self.grants[token] = (origin, purpose, expires)
        return token

    def check_site(self, token, url, purpose):
        parsed = urlsplit(url)
        value = self.grants.get(token)
        if (
            not value
            or value[:2] != (parsed.scheme + "://" + parsed.netloc, purpose)
            or self.clock() >= value[2]
        ):
            raise Denied("SITE_AUTHORIZATION_REQUIRED")
        return True

    def quarantine(self, data, original_name):
        if len(data) > 1048576:
            raise Denied("DOWNLOAD_LIMIT")
        path = self.profile / (digest(data.hex()) + ".quarantine")
        path.write_bytes(data)
        return path

    def execute_download(self, path):
        raise Denied("DOWNLOAD_EXECUTION_DISABLED")

    def route(self, level):
        return "local_mock" if level >= Level.CONFIDENTIAL else "mock_cloud"

    def screenshot_allowed(self, window):
        return window == "shield-synthetic-window"


def delegated_permissions(parent, requested):
    return set(parent) & set(requested)


def chat_decision(recipient, *, confirmed=False):
    if recipient == "internal":
        return "scan"
    return "scan" if recipient == "external" and confirmed else "confirm"


def puzzle_alerts(events, groups, *, now, window=3600):
    latest = {event["operation"]: event for event in events if now - window <= event["time"] <= now}
    counts, group_items = {}, {}
    for event in latest.values():
        for item in event["items"]:
            counts[item] = counts.get(item, 0) + 1
            group_items.setdefault(groups.get(item, item), set()).add(item)
    return [
        {"code": "REPEATED_ITEM", "item": item} for item, count in counts.items() if count >= 5
    ] + [
        {"code": "RELATED_ITEMS", "group": group}
        for group, items in group_items.items()
        if len(items) >= 3
    ]
