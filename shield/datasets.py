"""All-or-nothing synthetic training preparation with no training or upload API."""

import json
import secrets
from dataclasses import dataclass, replace

from shield.budgets import DisclosureBudget
from shield.kernel import Denied
from shield.special_formats import inspect_special


@dataclass(frozen=True)
class Batch:
    id: str
    context: object
    intent: object
    payload: bytes


class TrainingBatch:
    def __init__(self, kernel, ledger):
        self.kernel, self.ledger = kernel, ledger
        self.batches, self.received = {}, []

    def prepare(self, context, files):
        self.kernel._check(context)
        if not 1 <= len(files) <= 32 or len(self.batches) >= 16:
            raise Denied("TRAINING_BATCH_LIMIT")
        checked, intents = [], []
        for index, (name, data) in enumerate(files):
            if len(data) > 16384:
                raise Denied("TRAINING_FILE_LIMIT")
            if name.endswith(".jsonl"):
                lines = data.decode("utf-8", errors="strict").splitlines()
                values = []
                for line in lines:
                    value = json.loads(line)
                    if (
                        not isinstance(value, dict)
                        or set(value) != {"text"}
                        or not isinstance(value["text"], str)
                    ):
                        raise Denied("TRAINING_SCHEMA")
                    values.append(value["text"])
                text = "\n".join(values)
            else:
                result = inspect_special(name, data)
                if not result.complete:
                    raise Denied("TRAINING_FILE_INCOMPLETE")
                text = result.text
            intent = self.kernel.prepare(
                context, text, recipient="local_mock", purpose="training", unattended=True
            )
            if intent.decision not in {"allow", "redact"}:
                raise Denied("TRAINING_AUTHORIZATION_REQUIRED")
            intents.append(intent)
            checked.append({"item": index + 1, "text": intent.text})
        payload = json.dumps(checked, ensure_ascii=False).encode()
        if len(payload) > 16384:
            raise Denied("TRAINING_BATCH_LIMIT")
        intent = replace(
            intents[0],
            id=secrets.token_hex(16),
            text=payload.decode(),
            asset_ids=tuple(sorted({item for i in intents for item in i.asset_ids})),
            level=max(i.level for i in intents),
        )
        self.kernel.intents[intent.id] = intent
        self.kernel.approved.add(intent.id)
        batch = Batch(intent.id, context, intent, payload)
        self.batches[batch.id] = batch
        return batch

    def send(self, context, batch):
        if self.batches.get(batch.id) is not batch or batch.context is not context:
            raise Denied("TRAINING_BATCH_SCOPE")
        self.kernel._intent(context, batch.intent.id)
        self.ledger.record(
            context,
            batch.intent,
            "training",
            batch.payload,
            "not_sent",
            guard=DisclosureBudget(self.ledger).guard(batch.intent, 0, False),
        )
        self.kernel.consume(context, batch.intent.id, text=batch.payload.decode())
        self.ledger.record(context, batch.intent, "training", batch.payload, "possibly_sent")
        self.received.append(batch.payload)
        self.received[:] = self.received[-16:]
        self.ledger.record(context, batch.intent, "training", batch.payload, "responded")
        del self.batches[batch.id]
        return {"mode": "mock_only", "operation": batch.id, "trained": False}
