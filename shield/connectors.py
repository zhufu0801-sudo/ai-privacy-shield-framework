"""Only freshly generated marked SQLite fixtures; no external service or account support."""

import json
import sqlite3
from pathlib import Path

from shield.kernel import Denied


class SyntheticDB:
    def __init__(self, path):
        self.path = Path(path).resolve()
        if self.path.drive.lower() != "d:" or not self.path.with_suffix(".synthetic").is_file():
            raise Denied("SYNTHETIC_DATABASE_REQUIRED")

    @classmethod
    def create(cls, path):
        path = Path(path).resolve()
        if path.drive.lower() != "d:" or path.exists():
            raise Denied("FRESH_D_DATABASE_REQUIRED")
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE orders (project TEXT, item TEXT, qty INTEGER,"
                " price INTEGER, secret TEXT)"
            )
            db.executemany(
                "INSERT INTO orders VALUES (?,?,?,?,?)",
                [
                    (p, f"synthetic-{i}", i, i * 10, "FAKE_FORMULA")
                    for p in ("p", "q")
                    for i in range(1, 4)
                ],
            )
        path.with_suffix(".synthetic").write_text("synthetic-only", encoding="utf-8")
        return cls(path)

    def query(self, project, query, *, columns):
        allowed = {"item", "qty", "price"}
        if (
            project not in {"p", "q"}
            or not columns
            or not set(columns) <= allowed
            or len(query) > 2048
        ):
            raise Denied("DATABASE_SCOPE")
        columns = sorted(columns)
        try:
            with sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True) as source:
                rows = source.execute(
                    "SELECT " + ",".join(columns) + " FROM orders WHERE project=?", (project,)
                ).fetchmany(101)
            if len(rows) > 100:
                raise Denied("DATABASE_ROW_LIMIT")
            # Project rows and allowed columns only; excluded data never enters this connection.
            with sqlite3.connect(":memory:") as view:
                view.execute("CREATE TABLE visible (" + ",".join(columns) + ")")
                view.executemany(
                    "INSERT INTO visible VALUES (" + ",".join("?" for _ in columns) + ")", rows
                )
                view.commit()
                view.set_authorizer(
                    lambda action, arg1, arg2, *_: (
                        sqlite3.SQLITE_OK
                        if action == sqlite3.SQLITE_SELECT
                        or (action == sqlite3.SQLITE_READ and arg1 == "visible" and arg2 in columns)
                        else sqlite3.SQLITE_DENY
                    )
                )
                view.set_progress_handler(lambda: 1, 2000)
                result = view.execute(query).fetchmany(101)
                if len(result) > 100:
                    raise Denied("DATABASE_ROW_LIMIT")
                return result
        except sqlite3.Error:
            raise Denied("DATABASE_QUERY_DENIED") from None

    def model_schema(self):
        return {
            "table": "visible",
            "columns": {"item": "text", "qty": "integer", "price": "integer"},
            "sample": ["synthetic-example", 2, 10],
            "code_execution": False,
        }

    def compute(self, project, method):
        if method != {"operation": "total"}:
            raise Denied("LOCAL_METHOD_NOT_APPROVED")
        rows = self.query(project, "SELECT qty, price FROM visible", columns={"qty", "price"})
        if len(rows) < 3:
            raise Denied("AGGREGATE_TOO_SMALL")
        return {
            "value": sum(qty * price for qty, price in rows),
            "disclosure": 2,
            "destination": "local_only",
            "rows": len(rows),
        }

    def export_aggregate(self, kernel, context, ledger, result, *, confirmed=False):
        # Caller must be trusted controller; no arbitrary SQL or raw row exports.
        if result != self.compute(context.project, {"operation": "total"}) or not confirmed:
            raise Denied("AGGREGATE_CONFIRM_REQUIRED")
        payload = json.dumps({"total": result["value"]})
        intent = kernel.prepare(context, payload, purpose="local_compute", strict=True)
        kernel.confirm(context, intent.id)
        from shield.budgets import DisclosureBudget

        ledger.record(
            context,
            intent,
            "local_compute",
            payload.encode(),
            "not_sent",
            disclosure=2,
            guard=DisclosureBudget(ledger).guard(intent, 2, True),
        )
        kernel.consume(context, intent.id)
        ledger.record(
            context, intent, "local_compute", payload.encode(), "possibly_sent", disclosure=2
        )
        return payload
