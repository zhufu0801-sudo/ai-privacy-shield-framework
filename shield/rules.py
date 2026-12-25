"""Offline signed rule distribution. Only a pinned publisher key grants authenticity."""

import json

from cryptography.exceptions import InvalidSignature

INDUSTRY_PROFILES = {
    "software": {"version": 1, "synthetic_terms": ["架空漏洞甲", "仮の顧客基盤"]},
    "manufacturing": {"version": 1, "synthetic_terms": ["架空配方乙", "仮の工程条件"]},
    "creative": {"version": 1, "synthetic_terms": ["架空发布丙", "未公開の架空作品"]},
}


class SignedRules:
    def __init__(self, public_key):
        self.public_key, self.version, self.rules = public_key, 0, {}

    def install(self, payload: bytes, signature: bytes):
        if len(payload) > 65536:
            raise ValueError("Rule package too large")
        try:
            self.public_key.verify(signature, payload)
            data = json.loads(payload)
        except (InvalidSignature, ValueError):
            raise ValueError("Rule signature or structure invalid") from None
        if set(data) != {"version", "blocked_purposes"}:
            raise ValueError("Unsupported rule fields")
        if type(data["version"]) is not int or data["version"] <= self.version:
            raise ValueError("Rule replay or rollback")
        allowed = {
            "analyze",
            "search",
            "upload",
            "local_compute",
            "mcp",
            "write",
            "delete",
            "chat",
            "embedding",
            "training",
        }
        if (
            not isinstance(data["blocked_purposes"], list)
            or not set(data["blocked_purposes"]) <= allowed
        ):
            raise ValueError("Invalid rule values")
        self.version, self.rules = data["version"], data
