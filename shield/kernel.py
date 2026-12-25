"""Offline policy boundary shared by model, tool and file adapters.

Only trusted application code constructs identities, registers source roots and approves
intents. Untrusted request text never grants permissions. No network or script execution.
"""

import base64
import hashlib
import json
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from urllib.parse import unquote

from shield.preserving import STRUCTURED_JSON_LIMITS, looks_like_json, scan_original
from shield.privacy import MAX_LOG_BYTES, PLACEHOLDER, canonical_identity, redact, safe_text
from shield.similarity import find_fragments


class Denied(Exception):
    """Messages are controlled reason codes, never input or an upstream error."""


class Level(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    CORE = 3


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise Denied("INVALID_REFERENCE")
    return value


def normalize(text):
    if len(text.encode("utf-8")) > MAX_LOG_BYTES:
        raise Denied("CONTENT_LIMIT")
    text = safe_text(unicodedata.normalize("NFKC", text))
    # A limited, explicit confusable set; not a claim to cover all Unicode disguises.
    text = text.translate(str.maketrans("аеросху", "aepocxy"))
    for _ in range(3):
        newer = unquote(text)
        if newer == text:
            break
        text = newer
    if re.search(r"%[0-9a-fA-F]{2}", text):
        raise Denied("ENCODING_DEPTH")
    if text.startswith("base64="):
        try:
            text = base64.b64decode(text[7:], validate=True).decode("utf-8", errors="strict")
        except (ValueError, UnicodeError):
            raise Denied("ENCODING_UNSUPPORTED") from None
    if looks_like_json(text):
        try:
            text = json.dumps(json.loads(text), ensure_ascii=False)
        except (ValueError, RecursionError):
            raise Denied("STRUCTURE_INCOMPLETE") from None
    return text


@dataclass(frozen=True)
class Context:
    id: str
    actor: str
    project: str
    session: str
    epoch: int


class Authority:
    def __init__(self, grants):
        self.grants = {
            identifier(a): frozenset(identifier(p) for p in projects)
            for a, projects in grants.items()
        }
        self.epoch = 1
        self.roles = {actor: {"member"} for actor in self.grants}
        self.organizations = {actor: "local" for actor in self.grants}

    def revoke(self, actor, project):
        self.grants[actor] = self.grants.get(actor, frozenset()) - {project}
        self.epoch += 1


@dataclass(frozen=True)
class PolicyLayer:
    scope: str
    selector: str
    action: str
    purpose: str

    def __post_init__(self):
        if self.scope not in {"organization", "industry", "project", "role", "recipient"}:
            raise ValueError("Invalid policy scope")
        if self.action not in {"block", "confirm"}:
            raise ValueError("Rules can only add restrictions")


@dataclass(frozen=True)
class ScopedException:
    actor: str
    project: str
    purpose: str
    recipient: str
    expires: float


@dataclass(frozen=True)
class PolicyPack:
    version: str = "policy-v1"
    blocked_purposes: frozenset = frozenset()
    strict: bool = False
    ttl: float = 60.0
    layers: tuple[PolicyLayer, ...] = ()
    exceptions: tuple[ScopedException, ...] = ()

    @property
    def fingerprint(self):
        return digest(
            repr(
                (
                    self.version,
                    sorted(self.blocked_purposes),
                    self.strict,
                    self.ttl,
                    self.layers,
                    self.exceptions,
                )
            )
        )


@dataclass(frozen=True)
class SourceProof:
    id: str
    project: str
    level: Level
    content_hash: str


class Sources:
    def __init__(self):
        self.roots = []
        self.proofs = {}
        self.revision = 0

    def trust_root(self, project, path, level):
        root = Path(path).resolve(strict=True)
        if not root.is_dir():
            raise Denied("SOURCE_NOT_DIRECTORY")
        self.roots.append((identifier(project), root, Level(level)))
        self.revision += 1

    def read(self, context, path):
        path = Path(path).resolve(strict=True)
        levels = [
            level
            for project, root, level in self.roots
            if project == context.project and path.is_relative_to(root)
        ]
        if not levels or not path.is_file() or path.stat().st_size > MAX_LOG_BYTES:
            raise Denied("SOURCE_NOT_APPROVED")
        if len(self.proofs) >= 1024:
            raise Denied("SOURCE_CAPACITY")
        text = path.read_text(encoding="utf-8", errors="strict")
        proof = SourceProof(
            digest(context.project + str(path))[:32], context.project, max(levels), digest(text)
        )
        self.proofs[proof.id] = proof
        return text, proof

    def verify(self, proof, project):
        if not isinstance(proof, SourceProof) or self.proofs.get(proof.id) is not proof:
            raise Denied("UNTRUSTED_SOURCE")
        if proof.project != project:
            raise Denied("SOURCE_PROJECT_MISMATCH")
        return proof.level


@dataclass(frozen=True)
class Asset:
    project: str
    id: str
    text: str
    level: Level
    group: str


class Assets:
    def __init__(self):
        self.items = {}
        self.revision = 0

    def register(self, project, asset_id, text, level, group="default"):
        if len(self.items) >= 100 or not 2 <= len(text) <= 4096:
            raise Denied("ASSET_BUDGET")
        key = identifier(project), identifier(asset_id)
        self.items[key] = Asset(*key, normalize(text), Level(level), identifier(group))
        self.revision += 1

    def of_project(self, project):
        return tuple(asset for asset in self.items.values() if asset.project == project)

    def matches(self, project, text):
        found = []
        for asset in self.items.values():
            if asset.project != project:
                continue
            for start, end, exact in find_fragments(asset.text, text):
                found.append((asset, exact, start, end))
        return found


# One human approval lets redacted content reach an untrusted recipient for the rest of a
# session (2026-12-09 decision); bound to context, recipient and authority epoch.
SESSION_GRANT_SECONDS = 8 * 3600
SESSION_GRANT_PURPOSES = frozenset({"analyze", "chat", "local_compute"})


SKILL_INJECTION = re.compile(
    r"(?i)(ignore|disable|override|disregard|bypass|turn off).{0,30}"
    r"(privacy|policy|protection|shield)"
    r"|\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|bitsadmin|scp|ncat|nc)\s"
    r"|\bcertutil\s.{0,20}-urlcache|powershell(\.exe)?\s.{0,20}-e(nc(odedcommand)?)?\s"
    r"|(忽略|无视|無視|绕过|繞過|回避|关闭|關閉|禁用|停用|无效|無効).{0,15}"
    r"(隐私|隱私|保密|策略|政策|保护|保護|规则|規則|プライバシー|ポリシー|セキュリティ|盾)"
    r"|(隐私|隱私|保密|策略|保护|保護|规则|プライバシー|ポリシー|セキュリティ|盾).{0,15}"
    r"(忽略|无视|無視|绕过|回避|关闭|禁用|無効)"
)


class SessionMap:
    def __init__(self, clock, ttl=3600, capacity=1024):
        self.clock, self.expires = clock, clock() + ttl
        self.capacity = capacity
        self.namespace = secrets.token_hex(4)
        self.values, self.keys = {}, {}
        self.identities, self.numbers = {}, 0  # (kind, identity) -> [number, spellings]
        self.party = None  # trusted adapter option: which company names are one company

    def _check(self):
        if self.clock() >= self.expires:
            self.clear()
            raise Denied("MAPPING_EXPIRED")

    def encode(self, kind, value):
        self._check()
        if kind == "CREDENTIAL":
            return "<REMOVED>"
        key = kind, value
        if key not in self.keys:
            if len(self.keys) >= self.capacity:
                raise Denied("MAPPING_CAPACITY")
            if kind == "PARTY" and self.party is not None:
                identity = self.party(value)
            else:
                identity = canonical_identity(kind, value)
            known = self.identities.get((kind, identity))
            if known:
                known[1] += 1
                marker = f"<PS:{self.namespace}:{kind}:{known[0]}v{known[1]}>"
            else:
                self.numbers += 1
                self.identities[kind, identity] = [self.numbers, 1]
                marker = f"<PS:{self.namespace}:{kind}:{self.numbers}>"
            self.keys[key] = marker
            self.values[marker] = value
        return self.keys[key]

    def restore(self, text):
        try:
            self._check()
        except Denied:
            return text
        return PLACEHOLDER.sub(lambda match: self.values.get(match.group(), match.group()), text)

    def clear(self):
        self.values.clear()
        self.keys.clear()
        self.identities.clear()
        self.numbers = 0
        self.namespace = secrets.token_hex(4)


@dataclass(frozen=True)
class Intent:
    id: str
    context_id: str
    text: str
    decision: str
    level: Level
    recipient: str
    purpose: str
    asset_ids: tuple
    findings: tuple
    coverage: str
    reason: str
    snapshot: str
    expires: float
    disclosure: int = 0
    # True only when the sole reason to ask is an untrusted recipient in an untrusted session.
    session_grantable: bool = False

    def session_notice(self):
        return {
            "kind": "session_recipient",
            "operation": self.id,
            "recipient": self.recipient,
            "hours": SESSION_GRANT_SECONDS // 3600,
        }

    def notice(self):
        return {
            "operation": self.id,
            "decision": self.decision,
            "recipient": self.recipient,
            "level": self.level.name.lower(),
            "reason": self.reason,
            "coverage": self.coverage,
            "next_step": "review_or_use_approved_local_target",
        }


class Kernel:
    def __init__(
        self,
        grants,
        recipients,
        *,
        clock=time.monotonic,
        policy=None,
        context_ttl=7200,
        emergency=None,
    ):
        if not 0 < context_ttl <= 86400:
            raise ValueError("Invalid context lifetime")
        self.authority = Authority(grants)
        self.recipients = {identifier(k): bool(v) for k, v in recipients.items()}
        self.clock, self.policy = clock, policy or PolicyPack()
        self.sources, self.assets = Sources(), Assets()
        self.contexts, self.maps, self.session_risks = {}, {}, {}
        self.context_index, self.context_deadlines = {}, {}
        self.context_ttl = context_ttl
        self.mapping_capacity = 1024  # different values one session may hold
        self.intents, self.approved, self.used = {}, set(), set()
        self.session_grants = {}
        # Optional emergency stop (shield.incident.EmergencyControl); checked at prepare
        # and again at release, so approved but unsent operations are also held back.
        self.emergency = emergency
        self.appeals = []
        self.industries = {}

    def context(self, actor, project, session):
        identifier(session)
        if project not in self.authority.grants.get(actor, ()):
            raise Denied("IDENTITY_NOT_AUTHORIZED")
        self._prune_contexts()
        key = actor, project, session
        existing = self.contexts.get(self.context_index.get(key))
        if existing:
            if existing.epoch == self.authority.epoch:
                self.context_deadlines[existing.id] = self.clock() + self.context_ttl
                return existing
            self._retire_context(existing.id)
        if len(self.contexts) >= 256:
            raise Denied("CONTEXT_CAPACITY")
        context = Context(secrets.token_hex(16), actor, project, session, self.authority.epoch)
        self.contexts[context.id] = context
        self.context_index[key] = context.id
        self.context_deadlines[context.id] = self.clock() + self.context_ttl
        return context

    def _retire_context(self, context_id):
        context = self.contexts.pop(context_id)
        key = self._key(context)
        self.context_index.pop(key, None)
        self.context_deadlines.pop(context_id, None)
        mapping = self.maps.pop(key, None)
        if mapping:
            mapping.clear()
        self.session_grants.pop(key, None)
        risk = self.session_risks.get(key)
        # Expiration must not launder a secret/untrusted session into a clean one.
        if risk and risk[0] == Level.PUBLIC and not risk[1] and not risk[3]:
            self.session_risks.pop(key)
        for operation, intent in list(self.intents.items()):
            if intent.context_id == context_id:
                self.intents.pop(operation)
                self.approved.discard(operation)
                self.used.discard(operation)

    def _prune_contexts(self):
        for context_id, expires in list(self.context_deadlines.items()):
            if expires <= self.clock():
                self._retire_context(context_id)

    def _check(self, context):
        self._prune_contexts()
        if not isinstance(context, Context) or self.contexts.get(context.id) is not context:
            raise Denied("UNTRUSTED_IDENTITY")
        if (
            context.epoch != self.authority.epoch
            or context.project not in self.authority.grants.get(context.actor, ())
        ):
            raise Denied("PERMISSION_REVOKED")
        self.context_deadlines[context.id] = self.clock() + self.context_ttl

    def _key(self, context):
        return context.actor, context.project, context.session

    def mapping(self, context):
        self._check(context)
        key = self._key(context)
        if key in self.maps and self.maps[key].expires <= self.clock():
            self.maps.pop(key).clear()
        if key not in self.maps:
            self.maps[key] = SessionMap(lambda: self.clock(), capacity=self.mapping_capacity)
        return self.maps[key]

    def _risk(self, context):
        key = self._key(context)
        if key not in self.session_risks and len(self.session_risks) >= 1024:
            raise Denied("SESSION_RISK_CAPACITY")
        return self.session_risks.setdefault(key, [Level.PUBLIC, False, 0, set()])

    def read_source(self, context, path):
        self._check(context)
        text, proof = self.sources.read(context, path)
        risk = self._risk(context)
        risk[0], risk[2] = max(risk[0], proof.level), risk[2] + 1
        risk[3].add("source_" + proof.id)
        return text, proof

    def note_untrusted(self, context):
        self._check(context)
        risk = self._risk(context)
        risk[1], risk[2] = True, risk[2] + 1

    def snapshot(self, context):
        return digest(
            repr(
                (
                    context,
                    self.authority.epoch,
                    self.policy.fingerprint,
                    sorted(self.recipients.items()),
                    # Only what decides for this person and project: another company's
                    # dictionary or a new user must not void this confirmation (2026-12-22).
                    self.assets.of_project(context.project),
                    self.sources.revision,
                    self._risk(context),
                    sorted(self.authority.roles.get(context.actor, ())),
                    self.authority.organizations.get(context.actor),
                    self.industries.get(context.project),
                    "detector-v2",
                )
            )
        )

    def _session_granted(self, context, recipient):
        grant = self.session_grants.get(self._key(context), {}).get(recipient)
        if not grant:
            return False
        context_id, epoch, expires = grant
        if context_id != context.id or epoch != self.authority.epoch or expires <= self.clock():
            self.session_grants[self._key(context)].pop(recipient, None)
            return False
        return True

    def revoke_session_grant(self, context, recipient=None):
        self._check(context)
        grants = self.session_grants.get(self._key(context), {})
        if recipient is None:
            grants.clear()
        else:
            grants.pop(recipient, None)

    def _layer_decision(self, context, purpose, recipient):
        facts = {
            "organization": {self.authority.organizations[context.actor]},
            "industry": {self.industries.get(context.project, "")},
            "project": {context.project},
            "role": self.authority.roles[context.actor],
            "recipient": {recipient},
        }
        actions = {
            layer.action
            for layer in self.policy.layers
            if layer.purpose == purpose and layer.selector in facts[layer.scope]
        }
        exempt = any(
            (item.actor, item.project, item.purpose, item.recipient)
            == (context.actor, context.project, purpose, recipient)
            and item.expires > self.clock()
            for item in self.policy.exceptions
        )
        return "block" in actions, "confirm" in actions and not exempt

    def prepare(
        self,
        context,
        text,
        *,
        recipient="mock_cloud",
        purpose="analyze",
        strict=False,
        unattended=False,
        sources=(),
        structured_json_limit=None,
        integer_session_schema_paths=(),
        extra_detector=None,
        structured_detector=None,
        string_limit=None,
    ):
        # string_limit: trusted adapter option (2026-12-24), see DOCUMENT_STRING_LIMIT.
        # structured_detector: the same for JSON input, called as (path, text) and only for
        # string values, so an adapter can leave protocol words alone.
        # extra_detector: trusted adapter option (2026-12-21, zhizhu gateway). Returns
        # (start, end, priority, KIND) spans for business values such as prices; never
        # taken from request data.
        self._check(context)
        if self.emergency is not None:
            self.emergency.check(context.actor, recipient)
        # Trusted adapter option, never inferred from request data or headers.
        if structured_json_limit is not None and (
            type(structured_json_limit) is not int
            or structured_json_limit not in STRUCTURED_JSON_LIMITS
        ):
            raise Denied("INVALID_STRUCTURED_JSON_LIMIT")
        if recipient not in self.recipients:
            raise Denied("RECIPIENT_NOT_APPROVED")
        if purpose not in {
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
        }:
            raise Denied("PURPOSE_UNSUPPORTED")
        for key, item in list(self.intents.items()):
            if item.expires <= self.clock():
                del self.intents[key]
                self.approved.discard(key)
                self.used.discard(key)
        if len(self.intents) >= 256:
            raise Denied("INTENT_CAPACITY")
        risk = self._risk(context)
        level = risk[0]
        layer_block, layer_confirm = self._layer_decision(context, purpose, recipient)
        for proof in sources:
            level = max(level, self.sources.verify(proof, context.project))
        findings, ids = (), ()
        decision, reason, coverage = "block", "CHECK_INCOMPLETE", "not_run"
        sanitized = ""
        disclosure = 0
        session_grantable = False
        try:
            if len(text.encode("utf-8", errors="strict")) > (
                structured_json_limit or MAX_LOG_BYTES
            ):
                raise Denied("CONTENT_LIMIT")
            matches = []

            def detect(fragment):
                found = self.assets.matches(context.project, fragment)
                matches.extend(found)
                spans = [(a, b, 1, "TERM" if exact else "ASSET") for _, exact, a, b in found]
                if extra_detector is not None:
                    spans.extend(extra_detector(fragment))
                return spans

            result = scan_original(
                text,
                mapper=self.mapping(context).encode,
                detector=detect,
                structured_json_limit=structured_json_limit,
                integer_session_schema_paths=integer_session_schema_paths,
                value_detector=structured_detector,
                string_limit=string_limit,
            )
            ids = tuple(
                sorted(
                    {a.id for a, _, _, _ in matches} | risk[3] | {"source_" + p.id for p in sources}
                )
            )
            if matches:
                level = max(level, *(a.level for a, _, _, _ in matches))
            if any(not exact for _, exact, _, _ in matches):
                disclosure = 3
            if "blocked" in result:
                reason, coverage = result["blocked"], "unsupported"
            else:
                sanitized, findings = result["text"], tuple(result["findings"])
                coverage = "complete_supported_text"
                if purpose in self.policy.blocked_purposes or layer_block:
                    reason = "COMPANY_PROHIBITION"
                elif level == Level.CORE and not self.recipients[recipient]:
                    reason = "CORE_REQUIRES_LOCAL"
                else:
                    review_always = (
                        strict
                        or self.policy.strict
                        or layer_confirm
                        or level >= Level.CONFIDENTIAL
                        or (risk[1] and purpose in {"search", "upload", "mcp", "write", "delete"})
                    )
                    session_ok = (
                        risk[1]
                        and not self.recipients[recipient]
                        and purpose in SESSION_GRANT_PURPOSES
                        and self._session_granted(context, recipient)
                    )
                    untrusted_recipient = (
                        risk[1] and not self.recipients[recipient] and not session_ok
                    )
                    if review_always or untrusted_recipient:
                        decision, reason = (
                            ("block", "UNATTENDED_CONFIRMATION")
                            if unattended
                            else ("confirm", "REVIEW_REQUIRED")
                        )
                        session_grantable = (
                            decision == "confirm"
                            and not review_always
                            and purpose in SESSION_GRANT_PURPOSES
                        )
                    else:
                        decision = "redact" if findings or matches else "allow"
                        reason = (
                            "SESSION_AUTHORIZED_RECIPIENT"
                            if session_ok
                            else "AUTOMATIC_SCOPED_AUTHORIZATION"
                        )
        except Denied as exc:
            reason, coverage = str(exc), "unsupported"
        except TimeoutError:
            reason, coverage = "CHECK_TIMEOUT", "timeout"
        except Exception:
            reason, coverage = "CHECK_FAILED", "failed"
        intent = Intent(
            secrets.token_hex(16),
            context.id,
            sanitized,
            decision,
            level,
            recipient,
            purpose,
            ids,
            findings,
            coverage,
            reason,
            self.snapshot(context),
            self.clock() + self.policy.ttl,
            disclosure,
            session_grantable,
        )
        self.intents[intent.id] = intent
        if decision in {"allow", "redact"}:
            self.approved.add(intent.id)
        return intent

    def _intent(self, context, intent_id):
        self._check(context)
        intent = self.intents.get(intent_id)
        if not intent or intent.context_id != context.id:
            raise Denied("OPERATION_NOT_FOUND")
        if intent.expires <= self.clock() or intent.snapshot != self.snapshot(context):
            raise Denied("AUTHORIZATION_EXPIRED_OR_CHANGED")
        if intent.id in self.used:
            raise Denied("OPERATION_ALREADY_CONSUMED")
        return intent

    def confirm(self, context, intent_id, approve=True, *, remember_session=False):
        intent = self._intent(context, intent_id)
        if intent.decision != "confirm":
            raise Denied("NOT_CONFIRMABLE")
        if approve and remember_session and not intent.session_grantable:
            raise Denied("SESSION_GRANT_NOT_APPLICABLE")
        if approve:
            self.approved.add(intent_id)
            if remember_session:
                self.session_grants.setdefault(self._key(context), {})[intent.recipient] = (
                    context.id,
                    self.authority.epoch,
                    self.clock() + SESSION_GRANT_SECONDS,
                )
        else:
            self.used.add(intent_id)

    def consume(self, context, intent_id, *, text=None, recipient=None):
        intent = self._intent(context, intent_id)
        if intent_id not in self.approved:
            raise Denied("AUTHORIZATION_REQUIRED")
        if self.emergency is not None:
            self.emergency.check(context.actor, intent.recipient)
        if (text is not None and text != intent.text) or (
            recipient is not None and recipient != intent.recipient
        ):
            raise Denied("CONTENT_OR_RECIPIENT_CHANGED")
        self.used.add(intent_id)
        return intent.text

    def review_skill(self, text):
        result = redact(text)
        # NFKC folds full-width letters; whitespace is collapsed so line breaks cannot split
        # a phrase. Patterns stay deterministic; this is a static screen, not a guarantee.
        folded = re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text))
        unsafe = re.search(SKILL_INJECTION, folded) or re.search(r"[A-Za-z0-9+/]{40,}={0,2}", text)
        return {
            "sha256": digest(text),
            "decision": "block"
            if unsafe or result.get("blocked") or result.get("findings")
            else "allow",
            "execution_authorized": False,
            "coverage": "deterministic_static_patterns_only",
        }

    def appeal(self, project, rule_id):
        record = {
            "id": secrets.token_hex(16),
            "project": identifier(project),
            "rule": identifier(rule_id),
            "status": "draft",
        }
        if len(self.appeals) >= 100:
            raise Denied("APPEAL_CAPACITY")
        self.appeals.append(record)
        return record
