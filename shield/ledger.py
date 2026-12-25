"""Project-scoped encrypted hash chain, checkpoint and exact egress digests."""

import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from shield import sealed
from shield.kernel import Denied, digest, identifier

DELIVERY = {"not_sent": 0, "possibly_sent": 1, "responded": 2}
CLIENTS = {
    "claude",
    "codex",
    "zhizhu",
    "mcp",
    "browser",
    "file",
    "local_compute",
    "embedding",
    "training",
}


def asset_reference(project, asset):
    return digest(project + "\0" + asset)[:24]


def event_hash(record):
    return hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class Ledger:
    def __init__(self, directory, project, *, create=False):
        self.project = identifier(project)
        self.directory = Path(directory)
        name = digest(project)[:24]
        self.path = self.directory / (name + ".ledger")
        self.anchor = self.directory / (name + ".anchor")
        self.next_anchor = self.directory / (name + ".anchor.next")
        self.lockfile = self.directory / (name + ".lock")
        self.scope = "privacy-shield-ledger:" + project
        self.lock = threading.RLock()
        self.held = 0  # inside transaction(): only then is anything written
        if create and not self.path.exists() and not self.anchor.exists():
            self.directory.mkdir(parents=True, exist_ok=True)
            self._save([])
        self._read()

    @staticmethod
    def exists(directory, project):
        name = digest(identifier(project))[:24]
        return any((Path(directory) / (name + end)).exists() for end in (".ledger", ".anchor"))

    @contextmanager
    def transaction(self):
        with self.lock:
            with self.lockfile.open("a+b") as handle:
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt

                    try:
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    except OSError:
                        raise Denied("LEDGER_BUSY") from None
                else:
                    import fcntl

                    try:
                        # Released when the file is closed, also after a crash.
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        raise Denied("LEDGER_BUSY") from None
                self.held += 1
                try:
                    yield
                finally:
                    self.held -= 1
                    if os.name == "nt":
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

    def _save(self, events):
        """The coming checkpoint first, then the events, then the checkpoint itself: a full
        disk or a power cut in between leaves a state that _read can finish."""
        checkpoint = {"count": len(events), "head": events[-1]["hash"] if events else "0" * 64}
        sealed.save(self.next_anchor, checkpoint, self.scope + ":next")
        sealed.save(self.path, {"project": self.project, "events": events}, self.scope)
        sealed.save(self.anchor, checkpoint, self.scope + ":checkpoint")

    def _interrupted(self, anchor, events):
        """Exactly the last write is missing from the checkpoint, and it was announced."""
        before = {"count": len(events) - 1, "head": events[-1]["previous"]} if events else None
        if anchor != before or not self.next_anchor.exists():
            return False
        head = events[-1]["hash"] if events else "0" * 64
        return sealed.load(self.next_anchor, self.scope + ":next") == {
            "count": len(events),
            "head": head,
        }

    def _read(self):
        data = sealed.load(self.path, self.scope)
        anchor = (
            sealed.load(self.anchor, self.scope + ":checkpoint") if self.anchor.exists() else None
        )
        if data.get("project") != self.project or not isinstance(data.get("events"), list):
            raise Denied("LEDGER_PROJECT_MISMATCH")
        events = data["events"]
        previous = "0" * 64
        for number, event in enumerate(events, 1):
            record = {key: value for key, value in event.items() if key != "hash"}
            if (
                record.get("seq") != number
                or record.get("previous") != previous
                or event.get("hash") != event_hash(record)
            ):
                raise Denied("LEDGER_CHAIN_INVALID")
            previous = event["hash"]
        checkpoint = {"count": len(events), "head": previous}
        if anchor != checkpoint:
            if not self._interrupted(anchor, events):
                raise Denied(
                    "LEDGER_CHECKPOINT_MISMATCH" if anchor else "SEALED_STATE_MISSING_OR_INVALID"
                )
            if self.held:
                # Without the lock another process may be in the middle of its own write.
                sealed.save(self.anchor, checkpoint, self.scope + ":checkpoint")
        return events

    def record(self, context, intent, client, payload, delivery, *, disclosure=0, guard=None):
        if context.project != self.project or client not in CLIENTS or delivery not in DELIVERY:
            raise Denied("LEDGER_METADATA_INVALID")
        if type(disclosure) is not int or not 0 <= disclosure <= 4:
            raise Denied("LEDGER_DISCLOSURE_INVALID")
        with self.transaction():
            events = self._read()
            if guard is not None:
                guard(events)
            if len(events) >= 10000:
                raise Denied("LEDGER_CAPACITY")
            old = next(
                (event for event in reversed(events) if event["operation"] == intent.id), None
            )
            payload_hash = hashlib.sha256(payload).hexdigest()
            if old and (
                old["payload_hash"] != payload_hash
                or DELIVERY[delivery] <= DELIVERY[old["delivery"]]
            ):
                raise Denied("LEDGER_REPLAY_OR_DELIVERY_REGRESSION")
            event = {
                "seq": len(events) + 1,
                "previous": events[-1]["hash"] if events else "0" * 64,
                "time": round(time.time(), 3),
                "project": self.project,
                "operation": intent.id,
                "actor": digest(context.actor)[:24],
                "session": digest(context.session)[:24],
                "client": client,
                "recipient": identifier(intent.recipient),
                "items": [asset_reference(self.project, item) for item in intent.asset_ids],
                "classification": int(intent.level),
                "disclosure": disclosure,
                "rule": intent.snapshot,
                "authorization": "confirmed" if intent.decision == "confirm" else "automatic",
                "payload_hash": payload_hash,
                "delivery": delivery,
            }
            event["hash"] = event_hash(event)
            self._save([*events, event])
            return event

    def events(self):
        with self.transaction():
            return self._read()

    def records(self):
        latest = {}
        for event in self.events():
            latest[event["operation"]] = event
        return list(latest.values())

    def summary(self):
        result = {}
        for record in self.records():
            if record["delivery"] == "not_sent":
                continue
            for item in record["items"]:
                entry = result.setdefault(
                    item,
                    {
                        "item": item,
                        "count": 0,
                        "level": 0,
                        "recipients": set(),
                        "sessions": set(),
                        "first": record["time"],
                        "last": record["time"],
                    },
                )
                entry["count"] += 1
                entry["level"] = max(entry["level"], record["disclosure"])
                entry["recipients"].add(record["recipient"])
                entry["sessions"].add(record["session"])
                entry["last"] = record["time"]
        return [
            {
                **entry,
                "recipients": sorted(entry["recipients"]),
                "sessions": sorted(entry["sessions"]),
            }
            for entry in result.values()
        ]
