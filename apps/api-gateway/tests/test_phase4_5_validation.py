"""Phase 4.5 Validation Suite: botocore Stubber AWS discovery, 5-state IAM certainty, attack-path corpus, 150/1k/10k benchmarks, Gemini ungrounded rejection, and Prometheus metrics."""
import json
import os
import time
import tracemalloc
from types import SimpleNamespace
import uuid

import botocore.session
from botocore.stub import Stubber
import pytest
from sqlalchemy import select

from app.attack_graph.contracts import (
    EdgeStatus,
    EdgeType,
    GraphEdgeContract,
    GraphNodeContract,
    NodeType,
    ProvenanceKind,
)
from app.attack_graph.engine import AttackPathEngine, AttackPathScoringService
from app.attack_graph.explainer import GeminiPathExplainer
from app.attack_graph.ingestion import CloudGraphIngestionService
from app.connectors.aws.discovery import (
    AwsAttackGraphDiscovery,
    AwsIamPolicySimulator,
    DiscoverySnapshotPayload,
    evaluate_iam_statements,
)
from app.connectors.aws.session import AwsSessionFactory
from app.intelligence.gemini_provider import GeminiProvider, GeminiSettings
from app.models.attack_graph import GraphNode, GraphSnapshot
from tests.conftest import TestSession


def test_iam_5_state_certainty_and_conditions_session_scp():
    allow_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-south-1"}},
            },
        ],
    }
    # 1. No SCP -> potentially_grants_access / access_uncertain (due to Condition)
    res_cond = evaluate_iam_statements([allow_doc])
    assert res_cond["certainty_state"] == "access_uncertain"
    assert res_cond["action_certainty"]["kms:Decrypt"] == "access_uncertain"

    # 2. With SCP + no conditions -> effective_permission_established
    uncond_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}],
    }
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}],
    }
    res_est = evaluate_iam_statements([uncond_doc], scp_doc=scp_doc)
    assert res_est["certainty_state"] == "effective_permission_established"

    # 3. With observed CloudTrail action -> access_observed
    res_obs = evaluate_iam_statements([uncond_doc], scp_doc=scp_doc, observed_actions={"s3:GetObject"})
    assert res_obs["certainty_state"] == "access_observed"

    # 4. Session policy restricts away s3:GetObject -> implicit_or_explicit_deny
    sess_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["ec2:DescribeInstances"], "Resource": "*"}],
    }
    res_sess = evaluate_iam_statements([uncond_doc], session_policy_doc=sess_doc, scp_doc=scp_doc)
    assert res_sess["effective_allows"] == []
    assert res_sess["certainty_state"] == "implicit_or_explicit_deny"


def test_botocore_stubber_aws_discovery_and_iam_simulator():
    bc_sess = botocore.session.get_session()
    sts_client = bc_sess.create_client("sts", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    iam_client = bc_sess.create_client("iam", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    s3_client = bc_sess.create_client("s3", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    aa_client = bc_sess.create_client("accessanalyzer", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")

    sts_stub = Stubber(sts_client)
    iam_stub = Stubber(iam_client)
    s3_stub = Stubber(s3_client)
    aa_stub = Stubber(aa_client)

    sts_stub.add_response("get_caller_identity", {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/RO/s", "UserId": "AROA1"})

    iam_stub.add_response("list_users", {"Users": []})
    iam_stub.add_response("list_roles", {"Roles": [{"Path": "/", "RoleName": "AppRole", "RoleId": "AROA1234567890123456", "Arn": "arn:aws:iam::123456789012:role/AppRole", "CreateDate": "2026-01-01T00:00:00Z", "AssumeRolePolicyDocument": "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D"}]})
    iam_stub.add_response("list_groups", {"Groups": []})
    iam_stub.add_response("list_attached_role_policies", {"AttachedPolicies": []}, {"RoleName": "AppRole"})
    iam_stub.add_response("list_role_policies", {"PolicyNames": ["InlineS3"]}, {"RoleName": "AppRole"})
    iam_stub.add_response(
        "get_role_policy",
        {"RoleName": "AppRole", "PolicyName": "InlineS3", "PolicyDocument": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})},
        {"RoleName": "AppRole", "PolicyName": "InlineS3"},
    )
    iam_stub.add_response(
        "simulate_principal_policy",
        {"EvaluationResults": [{"EvalActionName": "s3:GetObject", "EvalResourceName": "*", "EvalDecision": "allowed"}]},
        {"PolicySourceArn": "arn:aws:iam::123456789012:role/AppRole", "ActionNames": ["s3:GetObject"]},
    )

    s3_stub.add_response("list_buckets", {"Buckets": [{"Name": "stub-bucket"}]})
    s3_stub.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}}, {"Bucket": "stub-bucket"})
    s3_stub.add_response("get_bucket_encryption", {"ServerSideEncryptionConfiguration": {"Rules": []}}, {"Bucket": "stub-bucket"})
    s3_stub.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy")

    aa_stub.add_response("list_analyzers", {"analyzers": []})

    # Partial failure on ec2 (AccessDenied)
    ec2_client = bc_sess.create_client("ec2", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    ec2_stub = Stubber(ec2_client)
    ec2_stub.add_client_error("describe_vpcs", service_error_code="UnauthorizedOperation")

    elbv2_client = bc_sess.create_client("elbv2", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    elbv2_stub = Stubber(elbv2_client)
    elbv2_stub.add_response("describe_load_balancers", {"LoadBalancers": []})

    rds_client = bc_sess.create_client("rds", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    rds_stub = Stubber(rds_client)
    rds_stub.add_response("describe_db_instances", {"DBInstances": []})

    kms_client = bc_sess.create_client("kms", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    kms_stub = Stubber(kms_client)
    kms_stub.add_response("list_keys", {"Keys": []})

    sm_client = bc_sess.create_client("secretsmanager", region_name="ap-south-1", aws_access_key_id="k", aws_secret_access_key="s")
    sm_stub = Stubber(sm_client)
    sm_stub.add_response("list_secrets", {"SecretList": []})

    clients = {
        "sts": sts_client,
        "iam": iam_client,
        "ec2": ec2_client,
        "elbv2": elbv2_client,
        "s3": s3_client,
        "rds": rds_client,
        "kms": kms_client,
        "secretsmanager": sm_client,
        "accessanalyzer": aa_client,
    }
    with sts_stub, iam_stub, ec2_stub, elbv2_stub, s3_stub, rds_stub, kms_stub, sm_stub, aa_stub:
        factory = AwsSessionFactory(client_factory=lambda svc, reg: clients[svc])
        payload = AwsAttackGraphDiscovery(factory).collect(region="ap-south-1")
        assert payload.account_id == "123456789012"
        assert payload.iam_roles[0]["inline_policies_count"] == 1
        assert "s3:GetObject" in payload.iam_roles[0]["evaluated_permissions"]["effective_allows"]
        assert payload.permissions_status["ec2_network"] is False
        assert payload.permissions_status["s3"] is True

        sim = AwsIamPolicySimulator(factory).simulate(
            principal_arn="arn:aws:iam::123456789012:role/AppRole",
            action_names=["s3:GetObject"],
        )
        assert sim["decisions"]["s3:GetObject"] == "allowed"


def test_attack_path_corpus_and_stale_evidence_penalty():
    scorer = AttackPathScoringService()
    entry = GraphNodeContract(external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", is_internet_exposed=True)
    target = GraphNodeContract(external_id="arn:aws:s3:::cj", node_type=NodeType.S3_BUCKET, label="cj", is_crown_jewel=True)
    edge = GraphEdgeContract(source_external_id="cidr:0.0.0.0/0", target_external_id="arn:aws:s3:::cj", edge_type=EdgeType.EXPOSED_TO_INTERNET)

    fresh_score, _, _ = scorer.score(entry_node=entry, target_node=target, edges=[edge], stale_edge_count=0)
    stale_score, _, factors = scorer.score(entry_node=entry, target_node=target, edges=[edge], stale_edge_count=2)
    assert stale_score < fresh_score
    assert any(f.factor == "stale_evidence_penalty" for f in factors)

    # Cycle & expired edge handling
    n1 = GraphNodeContract(external_id="n-1", node_type=NodeType.EC2_INSTANCE, label="n1", is_internet_exposed=True)
    n2 = GraphNodeContract(external_id="n-2", node_type=NodeType.IAM_ROLE, label="n2")
    e_cycle_1 = GraphEdgeContract(source_external_id="n-1", target_external_id="n-2", edge_type=EdgeType.RUNS_WITH_ROLE)
    e_cycle_2 = GraphEdgeContract(source_external_id="n-2", target_external_id="n-1", edge_type=EdgeType.CAN_ASSUME)
    e_expired = GraphEdgeContract(source_external_id="n-2", target_external_id="arn:aws:s3:::cj", edge_type=EdgeType.CAN_READ, status=EdgeStatus.EXPIRED)
    _, paths, _ = AttackPathEngine().compute([n1, n2, target], [e_cycle_1, e_cycle_2, e_expired])
    assert paths == []


def test_gemini_explainer_rejects_ungrounded_references():
    def _mock_ungrounded(**kwargs):
        return SimpleNamespace(
            id="int-bad",
            outputs=[
                SimpleNamespace(
                    text=json.dumps(
                        {
                            "summary": "Hallucinated summary",
                            "chokepoint_recommendation": "None",
                            "remediation_steps": ["Step 1"],
                            "evidence_references": ["fabricated:ref:999"],
                        }
                    )
                )
            ],
            usage=SimpleNamespace(total_input_tokens=50, total_output_tokens=20, total_tokens=70),
        )

    provider = GeminiProvider(
        settings=GeminiSettings(api_key="test-key"),
        client_factory=lambda _: SimpleNamespace(interactions=SimpleNamespace(create=_mock_ungrounded)),
    )
    explainer = GeminiPathExplainer(provider=provider)
    from app.attack_graph.contracts import AttackPathStep, AttackPathSummary

    summary = AttackPathSummary(
        id="p1",
        snapshot_id="s1",
        path_hash="h1",
        entry_node_id="n0",
        target_node_id="n1",
        entry_type="internet_cidr",
        target_asset_type="s3_bucket",
        hop_count=1,
        risk_score=85.0,
        severity="critical",
        scoring_version="path-risk-v1.0.0",
        is_validated=True,
        steps=[
            AttackPathStep(position=0, node_id="n0", external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", edge_type=EdgeType.EXPOSED_TO_INTERNET, provenance=ProvenanceKind.OBSERVED, evidence_ref="real:ref:1"),
            AttackPathStep(position=1, node_id="n1", external_id="arn:aws:s3:::cj", node_type=NodeType.S3_BUCKET, label="cj"),
        ],
    )
    expl, st = explainer.explain(summary)
    assert expl is None
    assert st == "rejected_ungrounded"


@pytest.mark.skipif(not (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")), reason="GEMINI_API_KEY not set")
def test_live_gemini_path_explanation():
    explainer = GeminiPathExplainer()
    from app.attack_graph.contracts import AttackPathStep, AttackPathSummary

    summary = AttackPathSummary(
        id="live-p1",
        snapshot_id="live-s1",
        path_hash="live-h1",
        entry_node_id="n0",
        target_node_id="n1",
        entry_type="internet_cidr",
        target_asset_type="s3_bucket",
        hop_count=1,
        risk_score=85.0,
        severity="critical",
        scoring_version="path-risk-v1.0.0",
        is_validated=True,
        steps=[
            AttackPathStep(position=0, node_id="n0", external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", edge_type=EdgeType.EXPOSED_TO_INTERNET, provenance=ProvenanceKind.OBSERVED, evidence_ref="s3:bucket:public:pab"),
            AttackPathStep(position=1, node_id="n1", external_id="arn:aws:s3:::public", node_type=NodeType.S3_BUCKET, label="public"),
        ],
    )
    expl, st = explainer.explain(summary)
    assert st == "completed"
    assert expl is not None


@pytest.mark.parametrize("node_count", [150, 1000, 10000])
def test_large_scale_graph_traversal_benchmarks(node_count: int):
    nodes = [
        GraphNodeContract(external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", is_internet_exposed=True)
    ]
    edges: list[GraphEdgeContract] = []
    for i in range(node_count - 2):
        ext = f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i}"
        nodes.append(GraphNodeContract(external_id=ext, node_type=NodeType.EC2_INSTANCE, label=f"i-{i}"))
        if i < 25:
            edges.append(GraphEdgeContract(source_external_id="cidr:0.0.0.0/0", target_external_id=ext, edge_type=EdgeType.EXPOSED_TO_INTERNET))
        elif i < 50:
            edges.append(GraphEdgeContract(source_external_id=f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i-25}", target_external_id=ext, edge_type=EdgeType.LATERAL_MOVEMENT_POSSIBLE))
    nodes.append(GraphNodeContract(external_id="arn:aws:s3:::crown", node_type=NodeType.S3_BUCKET, label="crown", is_crown_jewel=True))
    for i in range(25, 50):
        edges.append(GraphEdgeContract(source_external_id=f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i}", target_external_id="arn:aws:s3:::crown", edge_type=EdgeType.CAN_READ))

    tracemalloc.start()
    t0 = time.perf_counter()
    _, paths, _ = AttackPathEngine(max_depth=5, k_per_pair=5, max_paths_total=50).compute(nodes, edges)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert 1 <= len(paths) <= 50
    assert elapsed_ms < 5000.0
    assert peak_bytes < 128 * 1024 * 1024


@pytest.mark.asyncio
async def test_deleted_resources_and_prometheus_metrics_exposure(client):
    from app.models.tenant import Tenant

    svc = CloudGraphIngestionService()
    tid = str(uuid.uuid4())
    async with TestSession() as db:
        db.add(Tenant(id=tid, name="MetricsOrg", slug=f"metrics-{tid[:6]}"))
        await db.commit()

        p1 = DiscoverySnapshotPayload(
            account_id="123456789012",
            caller_arn="arn:aws:sts::123456789012:assumed-role/RO/m",
            region="ap-south-1",
            source_mode="synthetic_fixture",
            s3_buckets=[{"Name": "ephemeral-bucket", "IsPublic": True, "Encrypted": False}],
        )
        await svc.ingest_payload(db, tenant_id=tid, payload=p1)

        p2 = DiscoverySnapshotPayload(
            account_id="123456789012",
            caller_arn="arn:aws:sts::123456789012:assumed-role/RO/m",
            region="ap-south-1",
            source_mode="synthetic_fixture",
            s3_buckets=[],
        )
        await svc.ingest_payload(db, tenant_id=tid, payload=p2)

        snaps = (await db.execute(select(GraphSnapshot).where(GraphSnapshot.tenant_id == tid))).scalars().all()
        assert len(snaps) == 2  # Historical snapshots preserved

        deleted = (
            await db.execute(
                select(GraphNode).where(
                    GraphNode.tenant_id == tid,
                    GraphNode.external_id == "arn:aws:s3:::ephemeral-bucket",
                )
            )
        ).scalar_one()
        assert deleted.status == "deleted"

    r_metrics = await client.get("/metrics")
    assert r_metrics.status_code == 200
    assert "zeus_attack_graph_ingestion_duration_seconds" in r_metrics.text
    assert "zeus_attack_graph_traversal_duration_seconds" in r_metrics.text
    assert "zeus_attack_graph_nodes_total" in r_metrics.text
