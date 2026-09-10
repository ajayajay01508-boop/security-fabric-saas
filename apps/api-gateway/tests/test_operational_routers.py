"""Contract and behavior tests for the operational API routers."""

from unittest.mock import AsyncMock, patch


async def test_health_router_contract(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "api-gateway",
        "version": "1.0.0",
    }


async def test_readiness_reports_required_infrastructure(client):
    with patch("app.routers.health.redis_client") as redis, patch("app.routers.health.kafka_producer") as kafka:
        redis._client.ping = AsyncMock(return_value=True)
        kafka._producer.client.force_metadata_update = AsyncMock()
        response = await client.get("/health/readiness")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["checks"] == {
        "database": True,
        "kafka": True,
        "redis": True,
    }


async def test_incidents_require_authentication(client):
    response = await client.get("/incidents")
    assert response.status_code == 401


async def test_incidents_group_active_alerts(client, auth_headers, seeded_alert):
    response = await client.get("/incidents", headers=auth_headers)
    assert response.status_code == 200
    incidents = response.json()
    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == seeded_alert.source_ip
    assert incidents[0]["alert_count"] == 1
    assert incidents[0]["highest_severity"] == "high"


async def test_analytics_summarizes_persisted_alerts(client, auth_headers, seeded_alert):
    response = await client.get("/analytics/threat-distribution", headers=auth_headers)
    assert response.status_code == 200
    assert response.json() == {
        "total_alerts": 1,
        "by_severity": {"high": 1},
        "by_status": {"open": 1},
        "top_classifications": {"Brute Force SSH": 1},
    }


async def test_integration_catalog_requires_authentication(client):
    response = await client.get("/integrations/catalog")
    assert response.status_code == 401


async def test_integration_event_is_normalized_and_queued(client, auth_headers):
    with patch("app.routers.integrations.kafka_producer") as producer:
        producer.send = AsyncMock()
        response = await client.post(
            "/integrations/events/siem",
            headers=auth_headers,
            json={
                "event_type": "endpoint.compromised",
                "external_id": "splunk-42",
                "payload": {"host": "workstation-7", "risk": 91},
            },
        )

    assert response.status_code == 202
    assert response.json()["provider"] == "siem"
    assert response.json()["status"] == "queued"
    topic, payload = producer.send.await_args.args[:2]
    assert topic == "integration-events"
    assert payload["event_type"] == "endpoint.compromised"
    assert payload["provider"] == "siem"
    assert payload["tenant_id"]


async def test_integration_provider_is_validated(client, auth_headers):
    response = await client.post(
        "/integrations/events/unknown",
        headers=auth_headers,
        json={"event_type": "test", "payload": {}},
    )
    assert response.status_code == 422


def test_gateway_exposes_eleven_router_modules():
    from app.main import app

    expected_paths = {
        "/auth/token",
        "/alerts",
        "/payments/status",
        "/telemetry/ingest",
        "/ws/threats",
        "/metrics/summary",
        "/admin/stats",
        "/health/readiness",
        "/incidents",
        "/analytics/threat-distribution",
        "/integrations/catalog",
    }
    registered_paths = {route.path for route in app.routes}
    assert expected_paths <= registered_paths


async def test_readiness_rejects_unavailable_dependencies(client):
    with patch("app.routers.health.redis_client") as redis, patch("app.routers.health.kafka_producer") as kafka:
        redis._client.ping = AsyncMock(side_effect=ConnectionError("offline"))
        kafka._producer = None
        response = await client.get("/health/readiness")
    assert response.status_code == 503
    assert response.json()["checks"] == {"database": True, "redis": False, "kafka": False}

async def test_kafka_failures_are_not_acknowledged():
    import pytest
    from app.services.kafka_service import KafkaProducerService
    service = KafkaProducerService()
    with pytest.raises(RuntimeError):
        await service.send("events", {})
    service._producer = AsyncMock()
    service._producer.send_and_wait.side_effect = ConnectionError("offline")
    with pytest.raises(ConnectionError):
        await service.send("events", {})
    await service.stop()
    assert service._producer is None
