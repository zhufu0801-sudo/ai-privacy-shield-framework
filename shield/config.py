import hashlib
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Policy:
    version: str = "logs-v0.1"
    sensitive_terms: tuple[str, ...] = ("ExampleSecretProject",)

    @classmethod
    def read(cls, path: Path) -> "Policy":
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if set(data) != {"version", "sensitive_terms"}:
            raise ValueError("Invalid policy keys")
        version, terms = data["version"], data["sensitive_terms"]
        if not isinstance(version, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", version):
            raise ValueError("Invalid policy version")
        if not isinstance(terms, list) or len(terms) > 100:
            raise ValueError("Invalid policy terms")
        if any(
            not isinstance(x, str)
            or not (
                (2 if re.search(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]", x) else 3)
                <= len(x)
                <= 128
            )
            for x in terms
        ):
            raise ValueError("Invalid policy term")
        if any(any(ord(c) < 32 or ord(c) == 127 for c in x) for x in terms):
            raise ValueError("Invalid policy term characters")
        return cls(version, tuple(terms))

    @property
    def digest(self) -> str:
        return hashlib.sha256(repr(self).encode()).hexdigest()


@dataclass(frozen=True)
class Settings:
    principals: tuple[tuple[str, str], ...]
    mock_token: str
    mock_admin_token: str
    audit_path: Path
    gateway_port: int = 8765
    mock_port: int = 18765
    policy: Policy = field(default_factory=Policy)
    body_limit: int = 131072
    preview_ttl: float = 300.0
    result_ttl: float = 60.0
    capacity: int = 32
    scan_timeout: float = 1.0
    model_timeout: float = 120.0
    response_limit: int = 262144
    sweep_interval: float = 1.0
    model_profile: str = "mock-log-analyzer-v1"

    def __post_init__(self):
        tokens = [token for _, token in self.principals] + [self.mock_token, self.mock_admin_token]
        if not self.principals or len(self.principals) > 32:
            raise ValueError("Invalid principals")
        if any(not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", t) for t in tokens):
            raise ValueError("Tokens must be independent random URL-safe secrets")
        if len(tokens) != len(set(tokens)):
            raise ValueError("Tokens must be distinct")
        if len({name for name, _ in self.principals}) != len(self.principals):
            raise ValueError("Principal identifiers must be unique")
        if not all(1024 <= p <= 65535 for p in (self.gateway_port, self.mock_port)):
            raise ValueError("Invalid loopback ports")
        if self.gateway_port == self.mock_port:
            raise ValueError("Ports must differ")
        if self.model_profile != "mock-log-analyzer-v1":
            raise ValueError("Only the mock profile is supported")

    @property
    def mock_url(self) -> str:
        return f"http://127.0.0.1:{self.mock_port}"

    @property
    def snapshot(self) -> str:
        return f"{self.policy.digest}:{self.mock_port}:{self.model_profile}"


def load_settings(state_dir: Path, policy_path: Path) -> Settings:
    data = json.loads((state_dir / "credentials.json").read_text(encoding="utf-8"))
    if set(data) != {
        "gateway_token",
        "mock_token",
        "mock_admin_token",
        "gateway_port",
        "mock_port",
    }:
        raise ValueError("Invalid credentials file")
    return Settings(
        principals=(("local-user", data["gateway_token"]),),
        mock_token=data["mock_token"],
        mock_admin_token=data["mock_admin_token"],
        gateway_port=data["gateway_port"],
        mock_port=data["mock_port"],
        audit_path=state_dir / "audit.jsonl",
        policy=Policy.read(policy_path),
    )
