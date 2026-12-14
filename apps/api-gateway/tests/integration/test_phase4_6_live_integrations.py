"""Phase 4.6 credential-gated live integration tests for AWS read-only discovery and Gemini 4 Hydrogen.

These tests NEVER fabricate live responses; they skip cleanly when authorized AWS or Gemini
credentials are not present in the runtime environment.
"""
import os

import pytest

from app.attack_graph.builders import GraphNormalizationService
from app.attack_graph.contracts import AttackPathStep, AttackPathSummary, NodeType
from app.attack_graph.engine import AttackPathEngine
from app.attack_graph.explainer import GeminiPathExplainer
from app.connectors.aws.discovery import AwsAttackGraphDiscovery
from app.connectors.aws.session import (
    AwsCredentialProvider,
    AwsIdentityValidator,
    AwsSessionFactory,
)

HAS_AWS_CREDS = bool(
    (os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"))
    or os.getenv("AWS_PROFILE")
    or os.getenv("AWS_ROLE_ARN")
    or os.getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
)
HAS_GEMINI_CREDS = bool(
    os.getenv("GEMINI_API_KEY")
    or os.getenv("GOOGLE_API_KEY")
    or (os.getenv("ZEUS_GEMINI_AUTH_MODE") == "vertex_ai" and (os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("VERTEX_PROJECT_ID")))
)


@pytest.mark.skipif(not HAS_AWS_CREDS, reason="Phase 4.6 credential-blocked: AWS credentials unavailable")
def test_live_aws_sts_and_readonly_attack_graph_discovery():
    region = os.getenv("AWS_REGION", "ap-south-1")
    role_arn = os.getenv("ZEUS_TEST_ROLE_ARN")
    external_id = os.getenv("ZEUS_TEST_EXTERNAL_ID")
    factory = AwsSessionFactory(
        credential_provider=AwsCredentialProvider(role_arn=role_arn, external_id=external_id)
    )
    identity, err = AwsIdentityValidator(factory).validate(region_name=region)
    assert err is None
    assert identity is not None
    assert identity.account_id

    payload = AwsAttackGraphDiscovery(factory).collect(region=region)
    assert payload.source_mode == "aws_live"
    assert payload.account_id == identity.account_id
    assert "sts" in payload.services_checked

    bundle = GraphNormalizationService().normalize(payload)
    _, paths, _ = AttackPathEngine().compute(bundle.nodes, bundle.edges)
    assert len(bundle.nodes) >= 1
    assert isinstance(paths, list)


@pytest.mark.skipif(not HAS_GEMINI_CREDS, reason="Phase 4.6 credential-blocked: Gemini credentials unavailable")
def test_live_gemini_4_hydrogen_path_explanation():
    explainer = GeminiPathExplainer()
    assert explainer.provider.is_configured

    summary = AttackPathSummary(
        id="phase46-live-check",
        snapshot_id="phase46-snap",
        path_hash="phase46-hash",
        entry_node_id="n0",
        target_node_id="n1",
        entry_type="internet_cidr",
        target_asset_type="s3_bucket",
        hop_count=1,
        risk_score=90.0,
        severity="critical",
        scoring_version="path-risk-v1.0.0",
        is_validated=True,
        steps=[
            AttackPathStep(
                position=0,
                node_id="n0",
                external_id="cidr:0.0.0.0/0",
                node_type=NodeType.INTERNET_CIDR,
                label="Internet (0.0.0.0/0)",
                evidence_ref="s3:bucket:test:public_access_block",
            ),
            AttackPathStep(
                position=1,
                node_id="n1",
                external_id="arn:aws:s3:::test-public-bucket",
                node_type=NodeType.S3_BUCKET,
                label="test-public-bucket",
            ),
        ],
    )
    expl, status = explainer.explain(summary)
    assert status == "completed"
    assert expl is not None
    assert expl.evidence_references
