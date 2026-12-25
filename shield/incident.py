"""Emergency stop and incident view (R030).

An emergency stop refuses new and not-yet-released egress for one actor, one recipient
(a connector or exit) or everything. State survives restart; an unreadable state file
stops everything (fail closed). Targets are stored only as hashes. The incident view
reads the egress ledger and separates sent / uncertain / not-sent operations; it never
promises recall of anything already sent.
"""

import json
import os
import tempfile
import time
from pathlib import Path

from shield.kernel import Denied, digest, identifier

KINDS = ("all", "actor", "recipient")
REASONS = frozenset({"SUSPECTED_LEAK", "POLICY_VIOLATION", "ANOMALY", "DRILL"})
BUCKETS = {"responded": "sent", "possibly_sent": "uncertain", "not_sent": "not_sent"}


def _target_key(kind, target):
    if kind == "all":
        if target is not None:
            raise ValueError("Global stop takes no target")
        return "*"
    if kind == "recipient":
        identifier(target)
    elif not isinstance(target, str) or not target:
        raise ValueError("Invalid stop target")
    return digest(kind + "\0" + target)[:32]


class EmergencyControl:
    def __init__(self, path=None, *, clock=time.time):
        self.path = Path(path) if path else None
        self.clock = clock
        self.stops = {}
        self.unreadable = False
        if self.path and self.path.exists():
            try:
                state = json.loads(self.path.read_text(encoding="utf-8"))
                if state.get("version") != 1 or not isinstance(state.get("stops"), list):
                    raise ValueError
                for stop in state["stops"]:
                    if (
                        stop["kind"] not in KINDS
                        or stop["reason"] not in REASONS
                        or not isinstance(stop["key"], str)
                    ):
                        raise ValueError
                    self.stops[(stop["kind"], stop["key"])] = {
                        "reason": stop["reason"],
                        "since": float(stop["since"]),
                    }
            except (OSError, ValueError, KeyError, TypeError):
                self.unreadable = True

    def _save(self):
        if not self.path:
            return
        state = {
            "version": 1,
            "stops": [
                {"kind": kind, "key": key, "reason": value["reason"], "since": value["since"]}
                for (kind, key), value in sorted(self.stops.items())
            ],
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".emergency-")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(state, stream)
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    def stop(self, kind, target=None, *, reason):
        if kind not in KINDS or reason not in REASONS:
            raise ValueError("Invalid emergency stop")
        self.stops[(kind, _target_key(kind, target))] = {"reason": reason, "since": self.clock()}
        self._save()

    def resume(self, kind, target=None):
        if kind not in KINDS:
            raise ValueError("Invalid emergency stop")
        self.stops.pop((kind, _target_key(kind, target)), None)
        self._save()

    def reset_unreadable(self):
        """Explicit human action after inspecting the state file; starts from no stops."""
        self.unreadable = False
        self.stops = {}
        self._save()

    def check(self, actor, recipient):
        if self.unreadable or ("all", "*") in self.stops:
            raise Denied("EMERGENCY_STOP")
        if ("actor", _target_key("actor", actor)) in self.stops:
            raise Denied("ACTOR_SUSPENDED")
        if ("recipient", _target_key("recipient", recipient)) in self.stops:
            raise Denied("RECIPIENT_SUSPENDED")

    def status(self):
        return {
            "fail_closed": self.unreadable,
            "stops": [
                {"kind": kind, "reason": value["reason"], "since": value["since"]}
                for (kind, _key), value in sorted(self.stops.items())
            ],
        }


def incident_view(ledger, *, actor=None, session=None, recipient=None, since=None):
    actor_key = digest(actor)[:24] if actor is not None else None
    session_key = digest(session)[:24] if session is not None else None
    counts = {"sent": 0, "uncertain": 0, "not_sent": 0}
    operations = []
    for record in ledger.records():
        if actor_key and record["actor"] != actor_key:
            continue
        if session_key and record["session"] != session_key:
            continue
        if recipient and record["recipient"] != recipient:
            continue
        if since is not None and record["time"] < since:
            continue
        bucket = BUCKETS.get(record["delivery"], "uncertain")
        counts[bucket] += 1
        operations.append(
            {
                "operation": record["operation"],
                "recipient": record["recipient"],
                "status": bucket,
                "classification": record["classification"],
                "time": record["time"],
                "payload_hash": record["payload_hash"],
            }
        )
    return {
        "counts": counts,
        "operations": operations,
        "recall_possible": False,
        "next_steps": [
            "STOP_FURTHER_EGRESS",
            "ROTATE_AFFECTED_CREDENTIALS",
            "REQUEST_PROVIDER_DELETION",
            "NOTIFY_OWNERS",
        ],
    }
