"""Local synthetic company controls; no directory, account, firewall or external DLP access."""

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse

from shield import sealed
from shield.kernel import Denied, Level, digest, identifier
from shield.privacy import redact
from shield.security import LocalBoundary


@dataclass(frozen=True)
class Retrieval:
    document: str
    project: str
    actor: str
    version: int
    epoch: int
    text: str


class Enterprise:
    def __init__(self, kernel, directory, *, clock=time.time):
        self.kernel, self.directory, self.clock = kernel, Path(directory).resolve(), clock
        if self.directory.drive.lower() != "d:":
            raise Denied("D_STATE_REQUIRED")
        self.directory.mkdir(parents=True, exist_ok=True)
        self.documents, self.versions, self.retrievals = {}, {}, {}
        self.retrieval_deadlines = {}
        self.alerts, self.stats, self.team_maps = [], {}, {}

    def _admin(self, actor):
        if "admin" not in self.kernel.authority.roles.get(actor, set()):
            raise Denied("ADMIN_REQUIRED")

    def _file(self, project, document):
        return self.directory / (digest(project + "\0" + document) + ".bin")

    def add_document(self, project, document, text, acl, level, *, ttl=3600):
        identifier(project)
        identifier(document)
        if len(text.encode()) > 16384 or not 0 < ttl <= 86400 or len(self.documents) >= 100:
            raise Denied("DOCUMENT_BUDGET")
        # This is a trusted ingestion API, not exposed to user/model HTTP input.
        key = project, document
        self.versions[key] = self.versions.get(key, 0) + 1
        value = {
            "project": project,
            "document": document,
            "text": text,
            "acl": sorted(acl),
            "level": int(level),
            "expires": self.clock() + ttl,
            "version": self.versions[key],
        }
        sealed.save(self._file(*key), value, "company-document:" + project)
        self.documents[key] = {k: v for k, v in value.items() if k != "text"}

    def _document(self, key):
        meta = self.documents.get(key)
        if not meta or meta["expires"] <= self.clock():
            raise Denied("DOCUMENT_MISSING_OR_EXPIRED")
        return sealed.load(self._file(*key), "company-document:" + key[0])

    def _prune_retrievals(self):
        for key, expires in list(self.retrieval_deadlines.items()):
            if expires <= self.clock():
                self.retrieval_deadlines.pop(key, None)
                self.retrievals.pop(key, None)

    def retrieve(self, context, query):
        self.kernel._check(context)
        self._prune_retrievals()
        if len(query) > 256:
            raise Denied("QUERY_BUDGET")
        results = []
        for key, meta in self.documents.items():
            if key[0] != context.project or context.actor not in meta["acl"]:
                continue
            value = self._document(key)
            if query.casefold() not in (key[1] + " " + value["text"]).casefold():
                continue
            if "SHIELD_CANARY_" in value["text"]:
                self.alerts.append(
                    {"code": "CANARY", "project": key[0], "item": digest(key[1])[:24]}
                )
                raise Denied("KNOWLEDGE_CANARY")
            scan = redact(value["text"])
            if "blocked" in scan:
                raise Denied("KNOWLEDGE_CHECK_INCOMPLETE")
            result = Retrieval(
                key[1],
                key[0],
                context.actor,
                value["version"],
                self.kernel.authority.epoch,
                scan["text"],
            )
            if len(self.retrievals) >= 256:
                raise Denied("RETRIEVAL_CAPACITY")
            self.retrievals[id(result)] = result
            self.retrieval_deadlines[id(result)] = self.clock() + 30
            results.append(result)
            if len(results) == 10:
                break
        return results[:10]

    def answer(self, context, results):
        self.kernel._check(context)
        self._prune_retrievals()
        for result in results:
            if (
                self.retrievals.get(id(result)) is not result
                or result.project != context.project
                or result.actor != context.actor
                or result.epoch != self.kernel.authority.epoch
            ):
                raise Denied("ANSWER_SCOPE_CHANGED")
            value = self._document((result.project, result.document))
            if context.actor not in value["acl"] or result.version != value["version"]:
                raise Denied("ANSWER_ACL_CHANGED")
        # A deterministic extractive answer. Arbitrary LLM answers are not accepted as verified.
        answer = {
            "answer": "\n".join(result.text for result in results),
            "sources": [result.document for result in results],
            "model": "local_mock",
        }
        for result in results:
            self.retrievals.pop(id(result), None)
            self.retrieval_deadlines.pop(id(result), None)
        return answer

    def index_document(self, project, document, *, target):
        value = self._document((project, document))
        if value["level"] >= Level.CONFIDENTIAL and target != "local_mock":
            raise Denied("CONFIDENTIAL_VECTOR_LOCAL_ONLY")
        if target not in {"local_mock", "mock_cloud"}:
            raise Denied("VECTOR_TARGET_UNKNOWN")
        scan = redact(value["text"])
        if "blocked" in scan or "SHIELD_CANARY_" in value["text"]:
            raise Denied("VECTOR_CHECK_FAILED")
        if value["level"] >= Level.CONFIDENTIAL:
            # No semantic classifier: retain only an asset reference for unformatted secrets.
            scan["text"] = "<ASSET:" + digest(project + "\0" + document)[:24] + ">"
        # Hash-derived dummy vectors; no model, endpoint, or semantic retrieval claim.
        stored = {
            "text": scan["text"],
            "vector": [int(digest(scan["text"])[i : i + 2], 16) / 255 for i in range(0, 16, 2)],
            "expires": value["expires"],
            "source": digest(document)[:24],
            "model": "mock-hash-v1",
        }
        sealed.save(
            self.directory / (digest(project + document) + ".vector.bin"),
            stored,
            "company-vector:" + project,
        )
        return stored

    def revoke(self, actor, target, project):
        self._admin(actor)
        self.kernel.authority.revoke(target, project)

    def receive_statistics(self, actor, project, rows):
        self._admin(actor)
        identifier(project)
        if not isinstance(rows, list) or len(rows) > 1000:
            raise Denied("STATISTICS_LIMIT")
        for row in rows:
            if (
                set(row) != {"item", "level", "count"}
                or not re.fullmatch("[0-9a-f]{24}", row["item"])
                or type(row["level"]) is not int
                or not 0 <= row["level"] <= 4
                or type(row["count"]) is not int
                or not 0 <= row["count"] <= 10000
            ):
                raise Denied("STATISTICS_SCHEMA")
        self.stats[project] = json.loads(json.dumps(rows))

    def statistics(self, actor, project):
        self._admin(actor)
        return self.stats.get(project, [])

    def employee_ledger(self, context, ledger):
        self.kernel._check(context)
        if context.project != ledger.project:
            raise Denied("LEDGER_PROJECT")
        return [r for r in ledger.records() if r["actor"] == digest(context.actor)[:24]]

    def put_mapping(self, actor, project, item, value, viewers):
        self._admin(actor)
        identifier(item)
        if redact(value).get("findings"):
            raise Denied("TEAM_MAPPING_SENSITIVE_FORMAT")
        entry = {"value": value, "viewers": sorted(viewers), "expires": self.clock() + 3600}
        path = self.directory / (digest(project + item) + ".map.bin")
        sealed.save(path, entry, "company-map:" + project)
        self.team_maps[project, item] = path

    def mapping(self, context, item):
        self.kernel._check(context)
        path = self.team_maps.get((context.project, item))
        if not path:
            raise Denied("TEAM_MAPPING_NOT_FOUND")
        entry = sealed.load(path, "company-map:" + context.project)
        if context.actor not in entry["viewers"] or entry["expires"] <= self.clock():
            raise Denied("TEAM_MAPPING_DENIED")
        return entry["value"]

    def purge(self):
        for key, meta in list(self.documents.items()):
            if meta["expires"] <= self.clock():
                self._file(*key).unlink(missing_ok=True)
                (self.directory / (digest(key[0] + key[1]) + ".vector.bin")).unlink(missing_ok=True)
                del self.documents[key]
        for key, path in list(self.team_maps.items()):
            entry = sealed.load(path, "company-map:" + key[0])
            if entry["expires"] <= self.clock():
                path.unlink(missing_ok=True)
                del self.team_maps[key]
        self.retrievals.clear()

    def embedded_status(self, method):
        states = {
            "proxy": "pending_application_verification",
            "contract": "contract_protected",
            "disabled": "disabled_policy_only",
            "local": "local_mock_only",
        }
        if method not in states:
            raise Denied("EMBEDDED_MODE_UNKNOWN")
        return states[method]

    def channel_status(self, channel):
        return {
            "memory": "sanitized_only",
            "ci": "approved_mock_only",
            "extension": "test_profile_only",
            "input_method": "cloud_policy_not_applied",
        }.get(channel, "unprotected")


class AnomalyMonitor:
    def __init__(self):
        self.events = []

    def record(self, project, actor, count):
        identifier(project)
        if type(count) is not int or not 0 <= count <= 10000:
            raise Denied("EVENT_SCHEMA")
        event = {
            "project": project,
            "actor_reference": digest(actor)[:24],
            "code": "BURST" if count >= 30 else "NORMAL",
            "count": count,
        }
        self.events.append(event)
        self.events[:] = self.events[-100:]
        return event

    def watermark(self, project, actor, text):
        return text + "\n[shield:" + digest(project + actor)[:12] + "]"


def create_enterprise_app(settings, company):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(LocalBoundary, principals=settings.principals, body_limit=16384)

    @app.exception_handler(Denied)
    async def denied(request, error):
        return JSONResponse({"error": "ENTERPRISE_SCOPE_DENIED"}, status_code=403)

    @app.get("/health/live")
    async def health():
        return {"mode": "mock_only", "os_policy_applied": False}

    @app.get("/admin/statistics/{project}")
    async def stats(project: str, request: Request):
        return company.statistics(request.state.principal, project)

    @app.post("/admin/statistics/{project}")
    async def receive(project: str, request: Request):
        company.receive_statistics(request.state.principal, project, await request.json())
        return {"accepted": True}

    @app.post("/admin/revoke")
    async def revoke(request: Request):
        body = await request.json()
        if set(body) != {"actor", "project"}:
            raise Denied("SCHEMA")
        company.revoke(request.state.principal, body["actor"], body["project"])
        return {"revoked": True}

    @app.post("/knowledge/{project}")
    async def knowledge(project: str, request: Request):
        body = await request.json()
        if set(body) != {"query"}:
            raise Denied("SCHEMA")
        context = company.kernel.context(request.state.principal, project, "knowledge")
        return company.answer(context, company.retrieve(context, body["query"]))

    return app
