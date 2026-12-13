"""Phase 2 tests: AWS read-only connectors (botocore Stubber), OCSF 1.9.0, Kafka, idempotency, and tenant isolation."""
from datetime import UTC, datetime
import uuid
import boto3
from botocore.stub import Stubber
import pytest
from sqlalchemy import select

from app.connectors.aws.collectors import (
    AwsCloudTrailConnector,
    AwsConfigConnector,
    AwsGuardDutyConnector,
    AwsSecurityHubConnector,
)
from app.connectors.aws.coordinator import (
    KAFKA_TOPIC_DLQ,
    KAFKA_TOPIC_FINDINGS,
    KAFKA_TOPIC_NORMALIZED,
    KAFKA_TOPIC_RAW,
    KAFKA_TOPIC_SYNC_STATUS,
    AwsSyncCoordinator,
)
from app.connectors.aws.session import AwsIdentityValidator, AwsSessionFactory
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.cloud import CloudFinding
from app.models.tenant import Tenant
from app.models.user import User
from app.normalization.ocsf import OCSF_SCHEMA_VERSION, AwsEventNormalizer
from app.routers.cloud import get_sync_coordinator
from tests.conftest import TestSession


class _FakeKafkaProducer:
    def __init__(self):
        self.messages: list[tuple[str, dict, str]] = []

    async def send(self, topic: str, payload: dict, key: str = ""):
        self.messages.append((topic, payload, key))


def _make_stubbed_factory(region: str = "ap-south-1"):
    """Build an AwsSessionFactory backed by botocore Stubbers for STS, SecurityHub, GuardDuty, CloudTrail, Config."""
    base_session = boto3.Session(
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        region_name=region,
    )
    clients: dict[str, tuple[object, Stubber]] = {}
    for svc in ("sts", "securityhub", "guardduty", "cloudtrail", "config"):
        c = base_session.client(svc, region_name=region)
        s = Stubber(c)
        clients[svc] = (c, s)

    factory = AwsSessionFactory(client_factory=lambda svc, _reg: clients[svc][0])
    return factory, clients


def test_sts_identity_validation_with_stubber():
    factory, clients = _make_stubbed_factory()
    _, sts_stub = clients["sts"]
    sts_stub.add_response(
        "get_caller_identity",
        {
            "UserId": "AIDACKCEVSQ6C2EXAMPLE",
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:role/CloudZeusReadOnly",
        },
    )
    sts_stub.activate()

    identity, err = AwsIdentityValidator(factory).validate("ap-south-1")
    assert err is None
    assert identity is not None
    assert identity.account_id == "123456789012"
    assert identity.arn.endswith("CloudZeusReadOnly")
    sts_stub.assert_no_pending_responses()


def test_securityhub_pagination_and_access_denied():
    factory, clients = _make_stubbed_factory()
    _, sh_stub = clients["securityhub"]
    sh_stub.add_response(
        "get_findings_v2",
        {
            "Findings": [
                {
                    "Id": "sh-finding-1",
                    "Title": "S3 bucket public read",
                    "Severity": {"Label": "HIGH"},
                    "AwsAccountId": "123456789012",
                    "Region": "ap-south-1",
                    "Resources": [{"Id": "arn:aws:s3:::demo-bucket", "Type": "AwsS3Bucket"}],
                }
            ],
            "NextToken": "page-2",
        },
        {"MaxResults": 100},
    )
    sh_stub.add_response(
        "get_findings_v2",
        {
            "Findings": [
                {
                    "Id": "sh-finding-2",
                    "Title": "IAM root MFA disabled",
                    "Severity": {"Label": "CRITICAL"},
                    "AwsAccountId": "123456789012",
                    "Region": "ap-south-1",
                    "Resources": [{"Id": "arn:aws:iam::123456789012:root", "Type": "AwsIamUser"}],
                }
            ]
        },
        {"MaxResults": 100, "NextToken": "page-2"},
    )
    sh_stub.activate()

    res = AwsSecurityHubConnector(factory).collect("ap-south-1")
    assert res.permission_ok is True
    assert len(res.items) == 2
    assert res.errors == []
    sh_stub.assert_no_pending_responses()

    # AccessDenied handling
    factory2, clients2 = _make_stubbed_factory()
    _, sh_stub2 = clients2["securityhub"]
    sh_stub2.add_client_error("get_findings_v2", service_error_code="AccessDeniedException")
    sh_stub2.activate()
    res2 = AwsSecurityHubConnector(factory2).collect("ap-south-1")
    assert res2.permission_ok is False
    assert len(res2.errors) == 1


def test_guardduty_cloudtrail_config_collectors_with_stubber():
    factory, clients = _make_stubbed_factory()
    _, gd_stub = clients["guardduty"]
    gd_stub.add_response("list_detectors", {"DetectorIds": ["det-1"]})
    gd_stub.add_response(
        "list_findings",
        {"FindingIds": ["gd-1"]},
        {"DetectorId": "det-1", "MaxResults": 50},
    )
    gd_stub.add_response(
        "get_findings",
        {
            "Findings": [
                {
                    "AccountId": "123456789012",
                    "Arn": "arn:aws:guardduty:ap-south-1:123456789012:detector/det-1/finding/gd-1",
                    "CreatedAt": "2026-12-13T00:00:00Z",
                    "Id": "gd-1",
                    "Region": "ap-south-1",
                    "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-0123"}},
                    "SchemaVersion": "2.0",
                    "Severity": 8.0,
                    "Title": "CryptoCurrency mining detected",
                    "Type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
                    "UpdatedAt": "2026-12-13T00:05:00Z",
                }
            ]
        },
        {"DetectorId": "det-1", "FindingIds": ["gd-1"]},
    )
    gd_stub.activate()

    gd_res = AwsGuardDutyConnector(factory).collect("ap-south-1")
    assert gd_res.permission_ok is True
    assert len(gd_res.items) == 1
    gd_stub.assert_no_pending_responses()

    _, ct_stub = clients["cloudtrail"]
    ct_stub.add_response(
        "lookup_events",
        {
            "Events": [
                {
                    "EventId": "ct-ev-1",
                    "EventName": "ConsoleLogin",
                    "EventSource": "signin.amazonaws.com",
                    "EventTime": datetime(2026, 12, 13, 1, 0, tzinfo=UTC),
                    "Username": "ajay",
                    "Resources": [{"ResourceName": "ajay", "ResourceType": "AWS::IAM::User"}],
                }
            ],
            "NextToken": "ct-next",
        },
    )
    ct_stub.add_client_error("lookup_events", service_error_code="ThrottlingException")
    ct_stub.activate()

    ct_res = AwsCloudTrailConnector(factory).collect("ap-south-1")
    assert len(ct_res.items) == 1
    assert any("ThrottlingException" in e for e in ct_res.errors)
    ct_stub.assert_no_pending_responses()

    _, cfg_stub = clients["config"]
    cfg_stub.add_response("describe_config_rules", {"ConfigRules": [{"ConfigRuleName": "s3-bucket-ssl-requests-only", "Source": {"Owner": "AWS", "SourceIdentifier": "S3_BUCKET_SSL_REQUESTS_ONLY"}}]})
    cfg_stub.add_response(
        "describe_compliance_by_config_rule",
        {
            "ComplianceByConfigRules": [
                {
                    "ConfigRuleName": "s3-bucket-ssl-requests-only",
                    "Compliance": {"ComplianceType": "NON_COMPLIANT"},
                }
            ]
        },
        {"ConfigRuleNames": ["s3-bucket-ssl-requests-only"]},
    )
    cfg_stub.add_response(
        "get_compliance_details_by_config_rule",
        {
            "EvaluationResults": [
                {
                    "ComplianceType": "NON_COMPLIANT",
                    "EvaluationResultIdentifier": {
                        "EvaluationResultQualifier": {
                            "ResourceId": "demo-insecure-bucket",
                            "ResourceType": "AWS::S3::Bucket",
                        }
                    },
                    "ResultRecordedTime": datetime(2026, 12, 13, 2, 0, tzinfo=UTC),
                }
            ]
        },
        {
            "ConfigRuleName": "s3-bucket-ssl-requests-only",
            "ComplianceTypes": ["NON_COMPLIANT", "COMPLIANT", "INSUFFICIENT_DATA"],
            "Limit": 25,
        },
    )
    cfg_stub.activate()

    cfg_res = AwsConfigConnector(factory).collect("ap-south-1")
    assert cfg_res.permission_ok is True
    assert len(cfg_res.items) == 1
    assert cfg_res.items[0]["ConfigRuleName"] == "s3-bucket-ssl-requests-only"
    cfg_stub.assert_no_pending_responses()


def test_ocsf_190_mapping_and_incomplete_handling():
    normalizer = AwsEventNormalizer()

    sh = normalizer.normalize(
        "securityhub",
        {"Id": "sh-1", "Title": "Open SSH", "Severity": {"Label": "HIGH"}},
        tenant_id="t1",
        account_id="123456789012",
        region="ap-south-1",
    )
    assert sh.normalization_version == f"ocsf-{OCSF_SCHEMA_VERSION}"
    assert sh.normalized_event["metadata"]["version"] == "1.9.0"
    assert sh.normalized_event["class_uid"] == 2002
    assert sh.mapping_status == "mapped"

    ct_auth = normalizer.normalize(
        "cloudtrail",
        {"EventId": "e1", "EventName": "ConsoleLogin", "Username": "alice"},
        tenant_id="t1",
        account_id="123456789012",
        region="ap-south-1",
    )
    assert ct_auth.normalized_event["class_uid"] == 3002

    ct_api = normalizer.normalize(
        "cloudtrail",
        {"EventId": "e2", "EventName": "DescribeInstances", "Username": "alice"},
        tenant_id="t1",
        account_id="123456789012",
        region="ap-south-1",
    )
    assert ct_api.normalized_event["class_uid"] == 6003

    cfg = normalizer.normalize(
        "config",
        {"ConfigRuleName": "encrypted-volumes", "ComplianceType": "NON_COMPLIANT"},
        tenant_id="t1",
        account_id="123456789012",
        region="ap-south-1",
    )
    assert cfg.normalized_event["class_uid"] == 2003
    assert cfg.severity == "high"

    incomplete = normalizer.normalize(
        "securityhub",
        {"Severity": {"Label": "LOW"}},
        tenant_id="t1",
        account_id="123456789012",
        region="ap-south-1",
    )
    assert incomplete.mapping_status == "incomplete"


@pytest.mark.asyncio
async def test_aws_sync_idempotency_kafka_dlq_and_tenant_isolation(client):
    async with TestSession() as session:
        t_a = Tenant(id=str(uuid.uuid4()), name="Cloud Alpha", slug=f"ca-{uuid.uuid4().hex[:6]}")
        t_b = Tenant(id=str(uuid.uuid4()), name="Cloud Beta", slug=f"cb-{uuid.uuid4().hex[:6]}")
        session.add_all([t_a, t_b])
        await session.flush()

        u_a = User(
            tenant_id=t_a.id,
            email=f"ca-{uuid.uuid4().hex[:6]}@test.com",
            hashed_password=hash_password("Pass123!"),
            full_name="Cloud A",
            organization="Cloud Alpha",
        )
        u_b = User(
            tenant_id=t_b.id,
            email=f"cb-{uuid.uuid4().hex[:6]}@test.com",
            hashed_password=hash_password("Pass123!"),
            full_name="Cloud B",
            organization="Cloud Beta",
        )
        session.add_all([u_a, u_b])
        await session.commit()
        await session.refresh(u_a)
        await session.refresh(u_b)

    tok_a = create_access_token({"sub": str(u_a.id), "tenant_id": t_a.id})
    tok_b = create_access_token({"sub": str(u_b.id), "tenant_id": t_b.id})
    headers_a = {"Authorization": f"Bearer {tok_a}"}
    headers_b = {"Authorization": f"Bearer {tok_b}"}

    # Fake coordinator with deterministic stubbed factory (two runs to test idempotency)
    kafka = _FakeKafkaProducer()

    def build_factory():
        factory, clients = _make_stubbed_factory()
        _, sts_stub = clients["sts"]
        sts_stub.add_response(
            "get_caller_identity",
            {
                "UserId": "AIDATEST",
                "Account": "123456789012",
                "Arn": "arn:aws:iam::123456789012:role/CloudZeusReadOnly",
            },
        )
        sts_stub.activate()

        _, sh_stub = clients["securityhub"]
        sh_stub.add_response(
            "get_findings_v2",
            {
                "Findings": [
                    {
                        "Id": "sh-idempotent-1",
                        "Title": "Public EBS Snapshot",
                        "Severity": {"Label": "HIGH"},
                        "AwsAccountId": "123456789012",
                        "Region": "ap-south-1",
                        "Resources": [{"Id": "snap-123", "Type": "AwsEc2Snapshot"}],
                    }
                ]
            },
        )
        sh_stub.activate()

        _, gd_stub = clients["guardduty"]
        gd_stub.add_response("list_detectors", {"DetectorIds": []})
        gd_stub.activate()

        _, ct_stub = clients["cloudtrail"]
        ct_stub.add_response("lookup_events", {"Events": []})
        ct_stub.activate()

        _, cfg_stub = clients["config"]
        cfg_stub.add_response("describe_config_rules", {"ConfigRules": []})
        cfg_stub.activate()
        return factory

    # Override coordinator dependency per call
    app.dependency_overrides[get_sync_coordinator] = lambda: AwsSyncCoordinator(
        session_factory=build_factory(), kafka_producer=kafka
    )
    try:
        # Create connection as Tenant A
        create_resp = await client.post(
            "/api/v1/cloud/aws/connections",
            json={
                "name": "Prod AWS ReadOnly",
                "role_arn": "arn:aws:iam::123456789012:role/CloudZeusReadOnly",
                "external_id": "secret-ext-id-must-not-leak",
                "regions": ["ap-south-1"],
            },
            headers=headers_a,
        )
        assert create_resp.status_code == 201
        conn_data = create_resp.json()
        conn_id = conn_data["id"]
        assert "external_id" not in conn_data

        # First sync
        sync1 = await client.post(
            f"/api/v1/cloud/aws/connections/{conn_id}/sync",
            headers=headers_a,
        )
        assert sync1.status_code == 200
        s1 = sync1.json()
        assert s1["findings_ingested"] == 1
        assert s1["findings_deduplicated"] == 0

        topics = {m[0] for m in kafka.messages}
        assert KAFKA_TOPIC_RAW in topics
        assert KAFKA_TOPIC_NORMALIZED in topics
        assert KAFKA_TOPIC_FINDINGS in topics
        assert KAFKA_TOPIC_SYNC_STATUS in topics

        # Second sync with fresh stub responses -> idempotent deduplication
        app.dependency_overrides[get_sync_coordinator] = lambda: AwsSyncCoordinator(
            session_factory=build_factory(), kafka_producer=kafka
        )
        sync2 = await client.post(
            f"/api/v1/cloud/aws/connections/{conn_id}/sync",
            headers=headers_a,
        )
        assert sync2.status_code == 200
        s2 = sync2.json()
        assert s2["findings_ingested"] == 0
        assert s2["findings_deduplicated"] == 1

        # Verify only 1 finding persisted in DB for Tenant A
        async with TestSession() as session:
            rows = (
                await session.execute(select(CloudFinding).where(CloudFinding.tenant_id == t_a.id))
            ).scalars().all()
            assert len(rows) == 1
            finding_id = rows[0].id

        # Tenant A can list & view finding
        list_a = await client.get("/api/v1/cloud/findings", headers=headers_a)
        assert list_a.status_code == 200
        assert len(list_a.json()) == 1
        detail_a = await client.get(f"/api/v1/cloud/findings/{finding_id}", headers=headers_a)
        assert detail_a.status_code == 200
        assert detail_a.json()["normalization_version"] == "ocsf-1.9.0"

        # Tenant B cannot see Tenant A's connection or findings (404 / empty)
        assert (await client.get("/api/v1/cloud/aws/connections", headers=headers_b)).json() == []
        assert (await client.get("/api/v1/cloud/findings", headers=headers_b)).json() == []
        assert (await client.get(f"/api/v1/cloud/findings/{finding_id}", headers=headers_b)).status_code == 404
        assert (
            await client.post(f"/api/v1/cloud/aws/connections/{conn_id}/sync", headers=headers_b)
        ).status_code == 404

        # Verify DLQ fallback on normalizer error
        class _BrokenNormalizer(AwsEventNormalizer):
            def normalize(self, *args, **kwargs):
                raise RuntimeError("broken schema")

        app.dependency_overrides[get_sync_coordinator] = lambda: AwsSyncCoordinator(
            session_factory=build_factory(),
            normalizer=_BrokenNormalizer(),
            kafka_producer=kafka,
        )
        sync_dlq = await client.post(
            f"/api/v1/cloud/aws/connections/{conn_id}/sync",
            headers=headers_a,
        )
        assert sync_dlq.status_code == 200
        assert sync_dlq.json()["status"] == "partial"
        assert any(m[0] == KAFKA_TOPIC_DLQ for m in kafka.messages)
    finally:
        app.dependency_overrides.clear()
