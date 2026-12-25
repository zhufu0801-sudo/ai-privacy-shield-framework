"""Policy simulation only. Deliberately has no OS firewall or account operations."""

from pathlib import Path

from shield.kernel import Denied
from shield.privacy import redact


class EgressPolicy:
    def __init__(self, applications, endpoints):
        self.applications = dict(applications)
        self.endpoints = frozenset(endpoints)

    def evaluate(
        self, application, signature_hash, host, port, *, account="company", unattended=False
    ):
        allowed = (
            self.applications.get(application) == signature_hash
            and (host, port) in self.endpoints
            and host == "127.0.0.1"
            and account == "company"
            and not unattended
        )
        return {
            "mode": "dry_run",
            "would_allow": allowed,
            "applied": False,
            "protection": "not_os_enforced",
        }

    def apply(self):
        raise Denied("SYSTEM_APPLICATION_DISABLED")


def environment_status(environment, *, remote=False, virtual_machine=False):
    foreign = (
        remote
        or virtual_machine
        or any(
            environment.get(key)
            for key in (
                "WSL_DISTRO_NAME",
                "SSH_CONNECTION",
                "container",
                "CONTAINER_SANDBOX_MOUNT_POINT",
            )
        )
    )
    return {
        "protection": "unprotected" if foreign else "local_mock_only",
        "requires_independent_gateway": bool(foreign),
        "os_enforced": False,
    }


def scan_export(root, files, scanner=None):
    root = Path(root).resolve()
    try:
        if len(files) > 100:
            raise Denied("EXPORT_BUDGET")
        for filename in files:
            path = Path(filename).resolve(strict=True)
            if not path.is_relative_to(root) or path.stat().st_size > 16384:
                raise Denied("EXPORT_SCOPE")
            text = path.read_text(encoding="utf-8", errors="strict")
            result = redact(text)
            if (
                result.get("blocked")
                or result.get("findings")
                or (scanner and not scanner.scan(text)["allowed"])
            ):
                raise Denied("EXPORT_REVIEW_REQUIRED")
        return {"allowed": True, "files": len(files), "mode": "offline"}
    except (OSError, UnicodeError, Denied):
        return {"allowed": False, "code": "EXPORT_CHECK_FAILED"}
