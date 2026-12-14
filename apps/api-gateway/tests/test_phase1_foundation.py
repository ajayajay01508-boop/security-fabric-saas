"""Phase 1 TDD tests: Tenant isolation, Audit events, and canonical Cloud posture routes."""
import pytest


@pytest.mark.asyncio
async def test_tenant_auto_provisioned_on_register_and_isolated(client):
    # Unauthenticated access must fail closed
    unauth = await client.get("/api/v1/tenants/me")
    assert unauth.status_code == 401

    # Register two users in separate organizations
    r1 = await client.post(
        "/auth/register",
        json={
            "email": "alice@alpha-corp.example",
            "password": "StrongPassword123!",
            "full_name": "Alice Alpha",
            "organization": "Alpha Corp",
        },
    )
    assert r1.status_code == 201

    r2 = await client.post(
        "/auth/register",
        json={
            "email": "bob@beta-corp.example",
            "password": "StrongPassword123!",
            "full_name": "Bob Beta",
            "organization": "Beta Corp",
        },
    )
    assert r2.status_code == 201

    t1 = (
        await client.post(
            "/auth/token",
            data={"username": "alice@alpha-corp.example", "password": "StrongPassword123!"},
        )
    ).json()["access_token"]
    t2 = (
        await client.post(
            "/auth/token",
            data={"username": "bob@beta-corp.example", "password": "StrongPassword123!"},
        )
    ).json()["access_token"]

    me1 = await client.get("/api/v1/tenants/me", headers={"Authorization": f"Bearer {t1}"})
    me2 = await client.get("/api/v1/tenants/me", headers={"Authorization": f"Bearer {t2}"})
    assert me1.status_code == 200
    assert me2.status_code == 200
    assert me1.json()["name"] == "Alpha Corp"
    assert me2.json()["name"] == "Beta Corp"
    assert me1.json()["id"] != me2.json()["id"]


@pytest.mark.asyncio
async def test_cloud_routes_require_auth_and_record_tenant_scoped_audit(client, monkeypatch):
    # Fail closed when unauthenticated
    assert (await client.get("/api/v1/cloud/posture")).status_code == 401
    assert (await client.get("/api/v1/cloud/aws/live-check")).status_code == 401
    assert (await client.get("/api/v1/audit")).status_code == 401

    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)

    # Register two separate tenants
    await client.post(
        "/auth/register",
        json={
            "email": "sec1@org1.example",
            "password": "StrongPassword123!",
            "full_name": "Sec One",
            "organization": "Org One",
        },
    )
    await client.post(
        "/auth/register",
        json={
            "email": "sec2@org2.example",
            "password": "StrongPassword123!",
            "full_name": "Sec Two",
            "organization": "Org Two",
        },
    )

    tok1 = (
        await client.post(
            "/auth/token",
            data={"username": "sec1@org1.example", "password": "StrongPassword123!"},
        )
    ).json()["access_token"]
    tok2 = (
        await client.post(
            "/auth/token",
            data={"username": "sec2@org2.example", "password": "StrongPassword123!"},
        )
    ).json()["access_token"]

    posture = await client.get("/api/v1/cloud/posture", headers={"Authorization": f"Bearer {tok1}"})
    assert posture.status_code == 200
    body = posture.json()
    assert body["mode"] == "simulated-baseline"
    assert set(body["providers"].keys()) == {"aws", "azure", "gcp"}

    probe = await client.get(
        "/api/v1/cloud/aws/live-check", headers={"Authorization": f"Bearer {tok1}"}
    )
    assert probe.status_code == 200
    assert probe.json()["mode"] == "simulated-fallback"

    # Org One sees its audit event; Org Two sees none
    audit1 = await client.get("/api/v1/audit", headers={"Authorization": f"Bearer {tok1}"})
    audit2 = await client.get("/api/v1/audit", headers={"Authorization": f"Bearer {tok2}"})
    assert audit1.status_code == 200
    assert audit2.status_code == 200
    assert any(e["action"] == "cloud.aws.live_check" for e in audit1.json())
    assert audit2.json() == []
