"""Unit tests for AWS session factory, identity validator, and sync coordinator."""
import uuid
from types import SimpleNamespace

import pytest
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from app.connectors.aws.coordinator import (
    KAFKA_TOPIC_DLQ,
    KAFKA_TOPIC_FINDINGS,
    KAFKA_TOPIC_NORMALIZED,
    KAFKA_TOPIC_RAW,
    KAFKA_TOPIC_SYNC_STATUS,
    AwsSyncCoordinator,
    _publish_kafka_safe,
)
from app.connectors.aws.session import (
    AwsCredentialProvider,
    AwsIdentityValidator,
    AwsSessionFactory,
)
from app.models.cloud import CloudConnection
from app.models.tenant import Tenant
from tests.conftest import TestSession


class _FakeStsClient:
    def __init__(self, identity=None, exc=None):
        self.identity = identity or {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:role/CloudZeusReadOnly",
            "UserId": "AROAEXAMPLE",
        }
        self.exc = exc
        self.assume_calls = []

    def get_caller_identity(self):
        if self.exc is not None:
            raise self.exc
        return self.identity

    def assume_role(self, **kwargs):
        self.assume_calls.append(kwargs)
        return {
            "Credentials": {
                "AccessKeyId": "ASIAEXAMPLE",
                "SecretAccessKey": "secret-example",
                "SessionToken": "token-example",
            }
        }


class _FakeKafkaProducer:
    def __init__(self, fail=False):
        self.fail = fail
        self.messages = []

    async def send(self, topic, payload, key=None):
        if self.fail:
            raise RuntimeError("kafka down")
        self.messages.append((topic, payload, key))


def test_credential_provider_without_and_with_role_arn():
    base = object()
    provider_default = AwsCredentialProvider()
    assert provider_default.get_session(base_session=base) is base

    sts = _FakeStsClient()
    provider_role = AwsCredentialProvider(
        role_arn="arn:aws:iam::123456789012:role/ReadOnly",
        external_id="ext-123",
    )
    assumed = provider_role.get_session(region_name="ap-south-1", base_session=base, sts_client=sts)
    assert assumed.region_name == "ap-south-1"
    assert sts.assume_calls[0]["ExternalId"] == "ext-123"


def test_session_factory_and_identity_validator_branches():
    sts = _FakeStsClient()
    factory = AwsSessionFactory(client_factory=lambda _svc, _reg: sts)
    identity, err = AwsIdentityValidator(factory).validate("ap-south-1")
    assert err is None
    assert identity is not None
    assert identity.account_id == "123456789012"

    for exc, expected_substr in [
        (NoCredentialsError(), "not configured"),
        (ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetCallerIdentity"), "STS validation failed"),
        (BotoCoreError(), "STS validation failed"),
        (ValueError("boom"), "Unexpected AWS identity error"),
    ]:
        err_factory = AwsSessionFactory(client_factory=lambda _s, _r, e=exc: _FakeStsClient(exc=e))
        ident, err_msg = AwsIdentityValidator(err_factory).validate("ap-south-1")
        assert ident is None
        assert expected_substr in (err_msg or "")


@pytest.mark.asyncio
async def test_publish_kafka_safe_handles_none_and_errors():
    await _publish_kafka_safe(None, "topic", {}, "k")
    failing = _FakeKafkaProducer(fail=True)
    await _publish_kafka_safe(failing, "topic", {"a": 1}, "k")


@pytest.mark.asyncio
async def test_coordinator_validate_and_sync_paths(monkeypatch):
    tenant_id = str(uuid.uuid4())
    async with TestSession() as db:
        db.add(Tenant(id=tenant_id, name="Test Tenant", slug=f"t-{tenant_id[:8]}"))
        conn = CloudConnection(
            tenant_id=tenant_id,
            provider="aws",
            name="prod-aws",
            regions=["ap-south-1"],
            status="pending",
        )
        db.add(conn)
        await db.commit()
        await db.refresh(conn)

        # 1. validate_connection failure
        bad_factory = AwsSessionFactory(client_factory=lambda _s, _r: _FakeStsClient(exc=NoCredentialsError()))
        coord_bad = AwsSyncCoordinator(session_factory=bad_factory)
        updated = await coord_bad.validate_connection(db, conn, actor_user_id=1)
        assert updated.status == "error"
        assert "not configured" in (updated.last_error or "")

        # 2. validate_connection success
        good_factory = AwsSessionFactory(client_factory=lambda _s, _r: _FakeStsClient())
        kafka = _FakeKafkaProducer()
        coord_good = AwsSyncCoordinator(session_factory=good_factory, kafka_producer=kafka)
        updated = await coord_good.validate_connection(db, conn, actor_user_id=1)
        assert updated.status == "connected"
        assert updated.account_id == "123456789012"

        # 3. sync_connection identity failure
        run_fail = await coord_bad.sync_connection(db, conn, actor_user_id=1)
        assert run_fail.status == "failed"

        # 4. sync_connection success with 1 valid event, 1 duplicate, 1 DLQ event
        raw_ok = {"Id": "sh-1", "Severity": {"Label": "HIGH"}, "Title": "Public S3"}
        raw_bad = {"Id": "sh-bad", "force_error": True}

        class _FakeCollector:
            def __init__(self, _factory):
                pass

            def collect(self, _region):
                return SimpleNamespace(
                    service="securityhub",
                    permission_ok=True,
                    errors=[],
                    items=[raw_ok, raw_ok, raw_bad],
                )

        class _FakeEmptyCollector:
            def __init__(self, _factory):
                pass

            def collect(self, _region):
                return SimpleNamespace(service="other", permission_ok=True, errors=[], items=[])

        class _FakeNormalizer:
            def normalize(self, *, service, raw, tenant_id, account_id, region):
                if raw.get("force_error"):
                    raise ValueError("bad payload")
                return SimpleNamespace(
                    event_fingerprint=f"fp-{service}-{raw['Id']}",
                    normalized_event={
                        "metadata": {"uid": f"{service}-{raw['Id']}", "version": "1.9.0"},
                        "finding_info": {"title": raw["Title"], "uid": raw["Id"]},
                    },
                    last_seen_at=None,
                    provider_updated_at=None,
                    provider="aws",
                    provider_finding_id=raw["Id"],
                    provider_service=service,
                    account_id=account_id,
                    region=region,
                    resource_id="arn:aws:s3:::public-bucket",
                    finding_type="misconfiguration",
                    severity="high",
                    title=raw["Title"],
                    description="Public bucket",
                    first_seen_at=None,
                    source_event_reference=f"securityhub:{raw['Id']}",
                    normalization_version="1.9.0",
                    mapping_status="mapped",
                    evidence_reference=None,
                    raw_event=raw,
                )

        monkeypatch.setattr("app.connectors.aws.coordinator.AwsSecurityHubConnector", _FakeCollector)
        monkeypatch.setattr("app.connectors.aws.coordinator.AwsGuardDutyConnector", _FakeEmptyCollector)
        monkeypatch.setattr("app.connectors.aws.coordinator.AwsCloudTrailConnector", _FakeEmptyCollector)
        monkeypatch.setattr("app.connectors.aws.coordinator.AwsConfigConnector", _FakeEmptyCollector)

        coord_sync = AwsSyncCoordinator(
            session_factory=good_factory,
            normalizer=_FakeNormalizer(),
            kafka_producer=kafka,
        )
        run_ok = await coord_sync.sync_connection(db, conn, actor_user_id=1)
        assert run_ok.status == "partial"
        assert run_ok.findings_ingested == 1
        assert run_ok.findings_deduplicated == 1
        topics = [t for t, _, _ in kafka.messages]
        assert KAFKA_TOPIC_RAW in topics
        assert KAFKA_TOPIC_NORMALIZED in topics
        assert KAFKA_TOPIC_FINDINGS in topics
        assert KAFKA_TOPIC_DLQ in topics
        assert KAFKA_TOPIC_SYNC_STATUS in topics
