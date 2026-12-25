import json
import secrets
import time

from cryptography.exceptions import InvalidSignature

from shield.kernel import Denied


class SignedTools:
    def __init__(self, pinned_public_key):
        self.key, self.version, self.tools = pinned_public_key, 0, ()

    def install(self, body, signature):
        try:
            if len(body) > 4096:
                raise ValueError
            self.key.verify(signature, body)
            data = json.loads(body)
            if (
                set(data) != {"version", "tools"}
                or type(data["version"]) is not int
                or data["version"] <= self.version
                or data["tools"] != ["synthetic.echo"]
            ):
                raise ValueError
        except (InvalidSignature, ValueError, TypeError):
            raise Denied("TOOL_SIGNATURE_OR_VERSION") from None
        self.version, self.tools = data["version"], tuple(data["tools"])


class FakeBroker:
    def __init__(self, *, clock=time.monotonic):
        self.clock, self.grants = clock, {}

    def issue(self, project, tool, *, expires):
        if (
            project not in {"p", "q"}
            or tool != "synthetic.echo"
            or not self.clock() < expires <= self.clock() + 60
        ):
            raise Denied("BROKER_SCOPE")
        token = secrets.token_hex(16)
        self.grants[token] = (project, tool, expires)
        return token

    def inject(self, token, project, tool):
        value = self.grants.get(token)
        if not value or value[:2] != (project, tool) or value[2] <= self.clock():
            raise Denied("BROKER_SCOPE")
        del self.grants[token]
        return {"X-Synthetic-Credential": "FAKE_LOCAL_ONLY"}
