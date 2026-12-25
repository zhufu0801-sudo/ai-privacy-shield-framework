import json

import httpx
import pytest

from shield.kernel import Denied, Kernel, Level

pytestmark = pytest.mark.windows_only


@pytest.fixture
def enterprise(tmp_path):
    from shield.enterprise import Enterprise

    kernel = Kernel(
        {"alice": {"p"}, "bob": {"q"}, "admin": set()}, {"mock_cloud": False, "local_mock": True}
    )
    kernel.authority.roles["admin"] = {"admin"}
    return Enterprise(kernel, tmp_path)


def test_unformatted_confidential_vector_text_is_not_raw(enterprise):
    company = enterprise
    company.add_document("p", "process", "23.55 degrees then mix 17:3", {"alice"}, Level.CORE)
    stored = company.index_document("p", "process", target="local_mock")
    assert "23.55" not in json.dumps(stored) and "17:3" not in json.dumps(stored)


def test_retrieved_answer_invalidates_when_source_acl_changes(enterprise):
    company = enterprise
    company.add_document("p", "sample", "safe", {"alice"}, Level.INTERNAL)
    ctx = company.kernel.context("alice", "p", "one")
    retrieved = company.retrieve(ctx, "sample")
    company.add_document("p", "sample", "safe", set(), Level.INTERNAL)
    with pytest.raises(Denied):
        company.answer(ctx, retrieved)


def test_expired_team_mapping_is_deleted_and_stats_are_metadata(enterprise):
    company = enterprise
    company.put_mapping("admin", "p", "map", "FAKE_NAME", {"alice"})
    path = company.team_maps["p", "map"]
    company.clock = lambda: 10**20
    company.purge()
    assert not path.exists()
    from shield.enterprise import AnomalyMonitor

    monitor = AnomalyMonitor()
    assert monitor.record("p", "alice", 30)["code"] == "BURST"
    assert "alice" not in json.dumps(monitor.events)


def test_rag_filters_source_acl_and_rechecks_after_revoke(enterprise):
    company = enterprise
    company.add_document("p", "salary", "FAKE_SALARY 500", {"alice"}, Level.CONFIDENTIAL)
    company.add_document("q", "formula", "FAKE_FORMULA 23.55", {"bob"}, Level.CORE)
    a = company.kernel.context("alice", "p", "one")
    b = company.kernel.context("bob", "q", "two")
    result = company.retrieve(a, "salary")
    assert [r.document for r in result] == ["salary"]
    assert company.retrieve(a, "formula") == []
    with pytest.raises(Denied):
        company.answer(b, result)
    company.revoke("admin", "alice", "p")
    with pytest.raises(Denied):
        company.answer(a, result)


def test_vector_and_log_ingestion_sanitizes_and_enforces_local(enterprise):
    company = enterprise
    company.add_document(
        "p", "secret", "password=FAKE_PRIVATE customer@example.test", {"alice"}, Level.CONFIDENTIAL
    )
    with pytest.raises(Denied):
        company.index_document("p", "secret", target="mock_cloud")
    stored = company.index_document("p", "secret", target="local_mock")
    assert "FAKE_PRIVATE" not in json.dumps(stored) and "customer@example.test" not in json.dumps(
        stored
    )
    assert all(b"FAKE_PRIVATE" not in p.read_bytes() for p in company.directory.glob("*.bin"))


def test_admin_stats_do_not_contain_employee_content_and_cannot_read_mapping(enterprise):
    company = enterprise
    company.receive_statistics("admin", "p", [{"item": "a" * 24, "level": 2, "count": 4}])
    assert company.statistics("admin", "p") == [{"item": "a" * 24, "level": 2, "count": 4}]
    with pytest.raises(Denied):
        company.receive_statistics(
            "admin", "p", [{"item": "x", "level": 0, "count": 1, "text": "secret"}]
        )
    with pytest.raises(Denied):
        company.statistics("alice", "p")
    company.put_mapping("admin", "p", "m1", "SYNTHETIC_VALUE", {"alice"})
    a = company.kernel.context("alice", "p", "one")
    assert company.mapping(a, "m1") == "SYNTHETIC_VALUE"
    with pytest.raises(Denied):
        company.mapping(company.kernel.context("bob", "q", "two"), "m1")


def test_canary_retention_and_four_embedded_ai_modes(enterprise):
    company = enterprise
    company.add_document("p", "trap", "SHIELD_CANARY_FAKE", {"alice"}, Level.CORE)
    with pytest.raises(Denied):
        company.retrieve(company.kernel.context("alice", "p", "one"), "trap")
    assert company.alerts[-1]["code"] == "CANARY"
    assert company.embedded_status("contract") == "contract_protected"
    assert company.embedded_status("proxy") == "pending_application_verification"
    assert company.channel_status("mobile") == "unprotected"
    company.clock = lambda: 10**20
    company.purge()
    assert company.documents == {}


async def test_management_api_auth_and_role_boundaries(enterprise, settings):
    from dataclasses import replace

    from shield.enterprise import create_enterprise_app

    settings = replace(settings, principals=(("admin", "A" * 43), ("alice", "B" * 43)))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_enterprise_app(settings, enterprise)),
        base_url="http://127.0.0.1",
    ) as client:
        assert (await client.get("/admin/statistics/p")).status_code == 401
        assert (
            await client.get("/admin/statistics/p", headers={"Authorization": "Bearer " + "B" * 43})
        ).status_code == 403
        assert (
            await client.get("/admin/statistics/p", headers={"Authorization": "Bearer " + "A" * 43})
        ).status_code == 200
