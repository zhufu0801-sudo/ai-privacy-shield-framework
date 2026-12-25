"""Optional DPAPI mapping persistence; explicit opt-in, scoped, seven-day default TTL."""

import re
import time
from pathlib import Path

from shield import sealed
from shield.kernel import Denied, identifier


class MappingVault:
    def __init__(self, path, project, actor, session, *, clock=time.time):
        self.path, self.clock = Path(path), clock
        self.scope = "mapping:" + ":".join(identifier(x) for x in (project, actor, session))

    def save(self, mapping, *, lifetime=7 * 86400, company_allows=True):
        if not company_allows or not 1 <= lifetime <= 30 * 86400:
            raise Denied("VAULT_NOT_ALLOWED")
        mapping._check()
        if any(":CREDENTIAL:" in key for key in mapping.values):
            raise Denied("CREDENTIAL_PERSISTENCE_FORBIDDEN")
        sealed.save(
            self.path,
            {
                "expires": self.clock() + lifetime,
                "namespace": mapping.namespace,
                "values": mapping.values,
            },
            self.scope,
        )

    def load(self, mapping):
        data = sealed.load(self.path, self.scope)
        if data.get("expires", 0) <= self.clock():
            self.path.unlink(missing_ok=True)
            raise Denied("VAULT_EXPIRED")
        values = data.get("values", {})
        if not isinstance(values, dict) or len(values) > 1024:
            raise Denied("VAULT_INVALID")
        for marker, value in values.items():
            if (
                not re.fullmatch(r"<PS:[a-f0-9]{8}:[A-Z_]+:[0-9]+(?:v[0-9]+)?>", marker)
                or ":CREDENTIAL:" in marker
                or not isinstance(value, str)
            ):
                raise Denied("VAULT_INVALID")
        mapping.namespace = data["namespace"]
        mapping.values = dict(values)
        mapping.keys = {(marker.split(":")[2], value): marker for marker, value in values.items()}
        mapping.expires = mapping.clock() + min(3600, data["expires"] - self.clock())
