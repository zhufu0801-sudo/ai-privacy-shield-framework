"""Stage 4: one confirmation per session for an untrusted model recipient (2026-12-09 decision).

The grant is bound to the session context and recipient, lasts at most 8 hours, and never
covers search/upload/MCP/write/delete purposes, confidential or core content, strict policy,
or unattended operation. Organization-authorized recipients keep needing no prompt.
"""

import json

import pytest

from shield.confirmation import ConfirmationPrompt
from shield.confirmation_ui import session_confirmation_message
from shield.kernel import SESSION_GRANT_SECONDS, Denied, Kernel, Level, PolicyPack

RECIPIENT = "anthropic_subscription"
TEXT = "please review contact alice@example.test"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def kernel(*, trusted=False, policy=None):
    clock = Clock()
    k = Kernel(
        {"alice": {"p", "q"}},
        {RECIPIENT: trusted, "other_cloud": False},
        clock=clock,
        policy=policy,
        context_ttl=86400,
    )
    return k, clock


def untrusted(k, session="s1", project="p"):
    context = k.context("alice", project, session)
    k.note_untrusted(context)
    return context


def grant(k, context, recipient=RECIPIENT):
    intent = k.prepare(context, TEXT, recipient=recipient)
    assert intent.decision == "confirm" and intent.session_grantable
    k.confirm(context, intent.id, remember_session=True)
    assert k.consume(context, intent.id) == intent.text
    return intent


def test_first_turn_is_session_grantable_and_later_turns_flow():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    later = k.prepare(context, TEXT, recipient=RECIPIENT)
    assert later.decision == "redact"
    assert later.reason == "SESSION_AUTHORIZED_RECIPIENT"
    assert not later.session_grantable
    assert "alice@example.test" not in later.text


def test_plain_approval_does_not_remember():
    k, _ = kernel()
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    k.confirm(context, intent.id)
    k.consume(context, intent.id)
    assert k.prepare(context, TEXT, recipient=RECIPIENT).decision == "confirm"


def test_rejection_creates_no_grant():
    k, _ = kernel()
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    k.confirm(context, intent.id, approve=False, remember_session=True)
    with pytest.raises(Denied, match="OPERATION_ALREADY_CONSUMED"):
        k.consume(context, intent.id)
    assert k.prepare(context, TEXT, recipient=RECIPIENT).decision == "confirm"


def test_grant_is_bound_to_session_project_and_recipient():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    assert k.prepare(untrusted(k, session="s2"), TEXT, recipient=RECIPIENT).decision == "confirm"
    assert k.prepare(untrusted(k, project="q"), TEXT, recipient=RECIPIENT).decision == "confirm"
    assert k.prepare(context, TEXT, recipient="other_cloud").decision == "confirm"


def test_grant_expires_after_eight_hours():
    k, clock = kernel()
    context = untrusted(k)
    grant(k, context)
    assert SESSION_GRANT_SECONDS == 8 * 3600
    clock.now += SESSION_GRANT_SECONDS - 1
    assert k.prepare(context, TEXT, recipient=RECIPIENT).decision == "redact"
    clock.now += 1
    assert k.prepare(context, TEXT, recipient=RECIPIENT).decision == "confirm"


@pytest.mark.parametrize("purpose", ["search", "upload", "mcp", "write", "delete"])
def test_risky_purposes_still_confirm_each_time(purpose):
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT, purpose=purpose)
    assert intent.decision == "confirm" and not intent.session_grantable


def test_risky_purpose_before_grant_is_not_grantable():
    k, _ = kernel()
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT, purpose="upload")
    assert intent.decision == "confirm" and not intent.session_grantable
    with pytest.raises(Denied, match="SESSION_GRANT_NOT_APPLICABLE"):
        k.confirm(context, intent.id, remember_session=True)
    with pytest.raises(Denied, match="AUTHORIZATION_REQUIRED"):
        k.consume(context, intent.id)


def test_confidential_content_still_confirms_each_time():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    k.assets.register("p", "asset-1", "synthetic formula ratio forty seven", Level.CONFIDENTIAL)
    intent = k.prepare(context, "note: synthetic formula ratio forty seven", recipient=RECIPIENT)
    assert intent.decision == "confirm" and not intent.session_grantable


def test_core_content_is_never_unlocked_by_a_session_grant():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    k.assets.register("p", "asset-2", "synthetic core recipe alpha beta", Level.CORE)
    intent = k.prepare(context, "see synthetic core recipe alpha beta", recipient=RECIPIENT)
    assert intent.decision == "block" and intent.reason == "CORE_REQUIRES_LOCAL"


def test_strict_policy_and_unattended_are_not_grantable():
    k, _ = kernel(policy=PolicyPack(strict=True))
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    assert intent.decision == "confirm" and not intent.session_grantable
    k2, _ = kernel()
    context2 = untrusted(k2)
    blocked = k2.prepare(context2, TEXT, recipient=RECIPIENT, unattended=True)
    assert blocked.decision == "block" and not blocked.session_grantable


def test_strict_request_ignores_existing_grant():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT, strict=True)
    assert intent.decision == "confirm" and not intent.session_grantable


def test_unattended_with_grant_flows_like_an_authorized_recipient():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    assert k.prepare(context, TEXT, recipient=RECIPIENT, unattended=True).decision == "redact"


def test_revoke_session_grant():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    k.revoke_session_grant(context)
    assert k.prepare(context, TEXT, recipient=RECIPIENT).decision == "confirm"


def test_permission_revocation_drops_grant():
    k, _ = kernel()
    context = untrusted(k)
    grant(k, context)
    k.authority.revoke("alice", "q")
    with pytest.raises(Denied):
        k.prepare(context, TEXT, recipient=RECIPIENT)
    fresh = untrusted(k)
    assert k.prepare(fresh, TEXT, recipient=RECIPIENT).decision == "confirm"


def test_context_expiry_drops_grant():
    k, clock = kernel()
    context = untrusted(k)
    grant(k, context)
    clock.now += 86400 + 1
    fresh = untrusted(k)
    assert fresh is not context
    assert k.prepare(fresh, TEXT, recipient=RECIPIENT).decision == "confirm"


def test_organization_authorized_recipient_needs_no_prompt():
    k, _ = kernel(trusted=True)
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    assert intent.decision == "redact"
    assert intent.reason == "AUTOMATIC_SCOPED_AUTHORIZATION"
    assert not intent.session_grantable


def test_clean_session_needs_no_prompt_and_is_not_grantable():
    k, _ = kernel()
    context = k.context("alice", "p", "clean")
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    assert intent.decision == "redact" and not intent.session_grantable


def test_grant_does_not_change_pending_intent_snapshot():
    k, _ = kernel()
    context = untrusted(k)
    first = k.prepare(context, TEXT, recipient=RECIPIENT)
    second = k.prepare(context, TEXT, recipient=RECIPIENT)
    k.confirm(context, first.id, remember_session=True)
    k.consume(context, first.id)
    k.confirm(context, second.id)
    assert k.consume(context, second.id) == second.text


def test_session_notice_has_metadata_only():
    k, _ = kernel()
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    notice = intent.session_notice()
    assert notice == {
        "kind": "session_recipient",
        "operation": intent.id,
        "recipient": RECIPIENT,
        "hours": 8,
    }
    assert "alice" not in json.dumps(notice)
    message = session_confirmation_message(notice)
    assert "本会话" in message and RECIPIENT in message and "8 小时" in message
    assert "联网搜索" in message and "仍逐次确认" in message


@pytest.mark.parametrize(
    "bad",
    [
        {"kind": "session_recipient", "operation": "x", "recipient": RECIPIENT},
        {"kind": "session_recipient", "operation": "x", "recipient": RECIPIENT, "hours": 9},
        {"kind": "session_recipient", "operation": "x", "recipient": "a b", "hours": 8},
        {"kind": "session_recipient", "operation": "x\n", "recipient": RECIPIENT, "hours": 8},
        {"kind": "other", "operation": "x", "recipient": RECIPIENT, "hours": 8},
        {"kind": "session_recipient", "operation": "x", "recipient": RECIPIENT, "hours": True},
        {
            "kind": "session_recipient",
            "operation": "x",
            "recipient": RECIPIENT,
            "hours": 8,
            "text": "alice@example.test",
        },
    ],
)
def test_session_message_rejects_other_shapes(bad):
    with pytest.raises(ValueError):
        session_confirmation_message(bad)


def test_prompt_uses_session_notice_for_grantable_intent():
    k, _ = kernel()
    context = untrusted(k)
    intent = k.prepare(context, TEXT, recipient=RECIPIENT)
    shown = []
    assert ConfirmationPrompt(lambda summary, timeout: shown.append(summary) or True).ask(intent)
    assert shown == [intent.session_notice()]
    plain = k.prepare(context, TEXT, recipient=RECIPIENT, purpose="upload")
    ConfirmationPrompt(lambda summary, timeout: shown.append(summary) or True).ask(plain)
    assert shown[-1] == plain.notice()
