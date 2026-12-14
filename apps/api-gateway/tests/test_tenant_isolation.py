"""Phase 1.5 TDD security tests: Strict multi-tenant isolation across all query paths."""
import json
import uuid

import pytest
from starlette.websockets import WebSocketDisconnect

from app.core.security import create_access_token, hash_password
from app.models.alert import Alert, AlertStatus, SeverityLevel
from app.models.tenant import Tenant
from app.models.user import User
from tests.conftest import TestSession


async def _seed_two_tenants():
    """Create Tenant A (User A1, User A2) and Tenant B (User B1) with alerts in each."""
    async with TestSession() as session:
        t_a = Tenant(id=str(uuid.uuid4()), name="Tenant Alpha", slug=f"alpha-{uuid.uuid4().hex[:6]}")
        t_b = Tenant(id=str(uuid.uuid4()), name="Tenant Beta", slug=f"beta-{uuid.uuid4().hex[:6]}")
        session.add_all([t_a, t_b])
        await session.flush()

        u_a1 = User(
            tenant_id=t_a.id,
            email="a1@alpha.test",
            hashed_password=hash_password("Pass123!"),
            full_name="User A1",
            organization="Tenant Alpha",
        )
        u_a2 = User(
            tenant_id=t_a.id,
            email="a2@alpha.test",
            hashed_password=hash_password("Pass123!"),
            full_name="User A2",
            organization="Tenant Alpha",
        )
        u_b1 = User(
            tenant_id=t_b.id,
            email="b1@beta.test",
            hashed_password=hash_password("Pass123!"),
            full_name="User B1",
            organization="Tenant Beta",
        )
        u_orphan = User(
            tenant_id=None,
            email="orphan@none.test",
            hashed_password=hash_password("Pass123!"),
            full_name="Orphan User",
            organization="",
        )
        session.add_all([u_a1, u_a2, u_b1, u_orphan])
        await session.flush()

        alert_a = Alert(
            tenant_id=t_a.id,
            threat_id=str(uuid.uuid4()),
            severity=SeverityLevel.CRITICAL,
            status=AlertStatus.OPEN,
            classification="Alpha Exfiltration",
            source_ip="10.10.1.5",
            destination_ip="198.51.100.1",
            confidence_score=0.95,
            description="Tenant A secret alert",
        )
        alert_b = Alert(
            tenant_id=t_b.id,
            threat_id=str(uuid.uuid4()),
            severity=SeverityLevel.HIGH,
            status=AlertStatus.OPEN,
            classification="Beta Brute Force",
            source_ip="10.20.2.9",
            destination_ip="203.0.113.5",
            confidence_score=0.88,
            description="Tenant B secret alert",
        )
        session.add_all([alert_a, alert_b])
        await session.commit()
        return {
            "t_a": t_a.id,
            "t_b": t_b.id,
            "u_a1": u_a1.id,
            "u_a2": u_a2.id,
            "u_b1": u_b1.id,
            "u_orphan": u_orphan.id,
            "alert_a_id": alert_a.id,
            "alert_b_id": alert_b.id,
        }


def _auth(user_id: int, tenant_id: str | None):
    claims = {"sub": str(user_id)}
    if tenant_id is not None:
        claims["tenant_id"] = tenant_id
    return {"Authorization": f"Bearer {create_access_token(claims)}"}


@pytest.mark.asyncio
async def test_cross_tenant_alerts_incidents_and_analytics_isolated(client):
    ids = await _seed_two_tenants()
    h_a1 = _auth(ids["u_a1"], ids["t_a"])
    h_a2 = _auth(ids["u_a2"], ids["t_a"])
    h_b1 = _auth(ids["u_b1"], ids["t_b"])
    h_orphan = _auth(ids["u_orphan"], None)

    # 1 & 2. Both User A1 and User A2 can access Tenant A records
    for hdrs in (h_a1, h_a2):
        res = await client.get("/alerts", headers=hdrs)
        assert res.status_code == 200
        assert [a["id"] for a in res.json()] == [ids["alert_a_id"]]

        detail = await client.get(f"/alerts/{ids['alert_a_id']}", headers=hdrs)
        assert detail.status_code == 200

    # 3 & 4. Cross-tenant reads return 404 (non-disclosing) and lists never leak
    assert (await client.get(f"/alerts/{ids['alert_b_id']}", headers=h_a1)).status_code == 404
    assert (await client.get(f"/alerts/{ids['alert_a_id']}", headers=h_b1)).status_code == 404

    b_list = await client.get("/alerts", headers=h_b1)
    assert b_list.status_code == 200
    assert [a["id"] for a in b_list.json()] == [ids["alert_b_id"]]

    # 5. Cross-tenant updates (acknowledge / resolve) fail with 404
    assert (
        await client.patch(f"/alerts/{ids['alert_b_id']}/acknowledge", json={"note": "x"}, headers=h_a1)
    ).status_code == 404
    assert (
        await client.patch(f"/alerts/{ids['alert_a_id']}/resolve", headers=h_b1)
    ).status_code == 404

    # 6. Cross-tenant CSV export only contains caller's tenant
    csv_a = await client.get("/alerts/export", headers=h_a1)
    assert "Alpha Exfiltration" in csv_a.text
    assert "Beta Brute Force" not in csv_a.text

    # 7. Incidents and Analytics cannot leak another tenant's records
    inc_a = await client.get("/incidents", headers=h_a1)
    assert inc_a.status_code == 200
    assert [i["source_ip"] for i in inc_a.json()] == ["10.10.1.5"]

    stats_a = await client.get("/alerts/stats", headers=h_a1)
    assert stats_a.json()["total"] == 1
    assert stats_a.json()["critical"] == 1
    assert stats_a.json()["high"] == 0

    dist_b = await client.get("/analytics/threat-distribution", headers=h_b1)
    assert dist_b.json()["total_alerts"] == 1
    assert "Beta Brute Force" in dist_b.json()["top_classifications"]
    assert "Alpha Exfiltration" not in dist_b.json()["top_classifications"]

    # 9 & 10. Unauthenticated and missing-tenant requests fail closed
    assert (await client.get("/alerts")).status_code == 401
    assert (await client.get("/alerts", headers=h_orphan)).status_code == 403
    assert (await client.get("/incidents", headers=h_orphan)).status_code == 403
    assert (await client.get("/analytics/threat-distribution", headers=h_orphan)).status_code == 403


@pytest.mark.asyncio
async def test_websocket_threats_filters_by_tenant_id(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services import kafka_service, redis_service

    class FakePubSub:
        def __init__(self, messages):
            self._messages = list(messages)

        async def listen(self):
            for m in self._messages:
                yield m
            await __import__("asyncio").sleep(0.05)

        async def unsubscribe(self, _channel):
            return None

    t_a = str(uuid.uuid4())
    t_b = str(uuid.uuid4())
    fake_messages = [
        {"type": "message", "data": json.dumps({"tenant_id": t_b, "classification": "Tenant B Secret"})},
        {"type": "message", "data": json.dumps({"tenant_id": t_a, "classification": "Tenant A Alert"})},
    ]

    async def fake_subscribe(_channel):
        return FakePubSub(fake_messages)

    async def _noop(): return None
    monkeypatch.setattr(kafka_service.kafka_producer, "start", _noop)
    monkeypatch.setattr(kafka_service.kafka_producer, "stop", _noop)
    monkeypatch.setattr("app.main.init_db", _noop)
    monkeypatch.setattr(redis_service.redis_client, "subscribe", fake_subscribe)

    token_a = create_access_token({"sub": "1", "tenant_id": t_a})
    with TestClient(app) as tc:
        with tc.websocket_connect(f"/ws/threats?token={token_a}") as ws:
            msg = ws.receive_json()
            assert msg["tenant_id"] == t_a
            assert msg["classification"] == "Tenant A Alert"

        # Missing tenant_id in token must fail closed (4001)
        token_no_tenant = create_access_token({"sub": "1"})
        with pytest.raises(WebSocketDisconnect):
            with tc.websocket_connect(f"/ws/threats?token={token_no_tenant}") as ws:
                ws.receive_text()
