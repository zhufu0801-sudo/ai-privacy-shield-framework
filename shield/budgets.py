"""Conservative cumulative budgets; failed reservations count until reviewed."""

from shield.kernel import Denied, Level
from shield.ledger import asset_reference


def classify_disclosure(intent):
    """Shared egress classifier; untracked source provenance stays conservative.

    No magnitude/relationship transformation is inferred from arbitrary text.
    Verified local aggregates use their separate trusted export path (level 2).
    """
    if type(intent.disclosure) is not int or not 0 <= intent.disclosure <= 4:
        raise Denied("INVALID_DISCLOSURE")
    return max(
        intent.disclosure,
        4 if any(item.startswith("source_") for item in intent.asset_ids) else 0,
    )


class DisclosureBudget:
    def __init__(self, ledger):
        self.ledger = ledger

    def decision(self, intent, disclosure, events=None):
        if type(disclosure) is not int or not 0 <= disclosure <= 4:
            raise Denied("INVALID_DISCLOSURE")
        latest = {
            event["operation"]: event
            for event in (self.ledger.events() if events is None else events)
        }
        refs = {asset_reference(self.ledger.project, item) for item in intent.asset_ids}
        counts = [
            sum(ref in item["items"] and item["operation"] != intent.id for item in latest.values())
            for ref in refs
        ]
        if intent.level == Level.CORE:
            return "block" if disclosure >= 3 else ("confirm" if disclosure > 0 else "allow")
        if intent.level == Level.CONFIDENTIAL and (disclosure > 2 or max(counts, default=0) >= 20):
            return "confirm"
        return "notify" if intent.level == Level.INTERNAL and disclosure > 3 else "allow"

    def guard(self, intent, disclosure, confirmed):
        def check(events):
            action = self.decision(intent, disclosure, events)
            if action == "block" or (action == "confirm" and not confirmed):
                raise Denied("DISCLOSURE_BUDGET_" + action.upper())

        return check
