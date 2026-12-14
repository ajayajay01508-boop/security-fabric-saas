"""Phase 4 TDD tests: AWS Discovery, Graph Normalization, Attack Path Engine, MITRE STIX 2.1, Gemini Explainer, RBAC, Tenant Isolation, and Performance."""
import json
import time
from types import SimpleNamespace
import uuid
import pytest
from sqlalchemy import select

from app.attack_graph.builders import GraphNormalizationService
from app.attack_graph.contracts import (
    EdgeStatus,
    EdgeType,
    GraphEdgeContract,
    GraphNodeContract,
    MappingKind,
    NodeType,
    ProvenanceKind,
)
from app.attack_graph.engine import AttackPathEngine
from app.attack_graph.explainer import GeminiPathExplainer
from app.attack_graph.mitre import MitreMapper, MitreStixRepository
from app.connectors.aws.discovery import (
    AwsAttackGraphDiscovery,
    evaluate_iam_statements,
)
from app.connectors.aws.fixtures import build_synthetic_aws_discovery_payload
from app.connectors.aws.session import AwsSessionFactory
from app.core.security import create_access_token, hash_password
from app.intelligence.gemini_provider import GeminiProvider, GeminiSettings
from app.main import app
from app.models.attack_graph import GraphEdge
from app.models.tenant import Tenant
from app.models.user import User
from app.routers.attack_graph import get_path_explainer
from tests.conftest import TestSession


def test_iam_policy_evaluation_explicit_deny_and_boundary():
    allow_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:*", "ec2:*", "iam:PassRole"], "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
        ],
    }
    boundary_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}],
    }
    res = evaluate_iam_statements([allow_doc], boundary_doc=boundary_doc)
    assert "s3:*" in res["effective_allows"]
    assert "s3:DeleteBucket" in res["explicit_denies"]
    # ec2:* and iam:PassRole filtered out by permissions boundary
    assert "ec2:*" not in res["effective_allows"]
    assert res["bounded_by_policy"] is True
    assert res["has_wildcard_admin"] is False


def test_aws_discovery_read_only_and_no_analyzer_auto_creation():
    calls: list[tuple[str, str]] = []

    class _FakeSts:
        def get_caller_identity(self):
            return {"Account": "111122223333", "Arn": "arn:aws:sts::111122223333:assumed-role/RO/s", "UserId": "AROAX"}

    class _FakeIam:
        def list_users(self, **kw):
            return {"Users": []}
        def list_roles(self, **kw):
            return {"Roles": []}
        def list_groups(self, **kw):
            return {"Groups": []}

    class _FakeEc2:
        def describe_vpcs(self): return {"Vpcs": []}
        def describe_subnets(self): return {"Subnets": []}
        def describe_route_tables(self): return {"RouteTables": []}
        def describe_internet_gateways(self): return {"InternetGateways": []}
        def describe_network_interfaces(self): return {"NetworkInterfaces": []}
        def describe_security_groups(self): return {"SecurityGroups": []}
        def describe_network_acls(self): return {"NetworkAcls": []}
        def describe_instances(self): return {"Reservations": []}

    class _FakeElbv2:
        def describe_load_balancers(self): return {"LoadBalancers": []}

    class _FakeS3:
        def list_buckets(self):
            return {"Buckets": [{"Name": "only-metadata-bucket"}]}
        def get_public_access_block(self, Bucket):
            return {"PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            }}
        def get_bucket_encryption(self, Bucket):
            return {"ServerSideEncryptionConfiguration": {}}
        def get_object(self, **kw):
            raise AssertionError("GetObject must NEVER be called by read-only discovery")

    class _FakeRds:
        def describe_db_instances(self): return {"DBInstances": []}

    class _FakeKms:
        def list_keys(self, **kw): return {"Keys": []}

    class _FakeSm:
        def list_secrets(self, **kw):
            return {"SecretList": [{"Name": "db-pass", "ARN": "arn:aws:secretsmanager:ap-south-1:111122223333:secret:db-pass"}]}
        def get_secret_value(self, **kw):
            raise AssertionError("GetSecretValue must NEVER be called by read-only discovery")

    class _FakeAccessAnalyzer:
        def list_analyzers(self):
            calls.append(("accessanalyzer", "list_analyzers"))
            return {"analyzers": []}
        def create_analyzer(self, **kw):
            raise AssertionError("create_analyzer must NEVER be called")

    clients = {
        "sts": _FakeSts(),
        "iam": _FakeIam(),
        "ec2": _FakeEc2(),
        "elbv2": _FakeElbv2(),
        "s3": _FakeS3(),
        "rds": _FakeRds(),
        "kms": _FakeKms(),
        "secretsmanager": _FakeSm(),
        "accessanalyzer": _FakeAccessAnalyzer(),
    }
    factory = AwsSessionFactory(client_factory=lambda svc, reg: clients[svc])
    payload = AwsAttackGraphDiscovery(factory).collect(region="ap-south-1")
    assert payload.account_id == "111122223333"
    assert payload.analyzers_found == 0
    assert len(payload.s3_buckets) == 1
    assert len(payload.secrets) == 1
    assert ("accessanalyzer", "list_analyzers") in calls


def test_graph_normalization_and_attack_path_engine_with_deny_blocking():
    payload = build_synthetic_aws_discovery_payload()
    bundle = GraphNormalizationService().normalize(payload)
    assert len(bundle.nodes) >= 10
    assert len(bundle.edges) >= 10

    engine = AttackPathEngine(max_depth=6, k_per_pair=3)
    critical_assets, paths, chokepoints = engine.compute(bundle.nodes, bundle.edges)
    assert len(critical_assets) >= 4
    assert len(paths) >= 2
    assert all(p.is_validated for p in paths)
    assert all(0.0 <= p.risk_score <= 100.0 for p in paths)
    assert len(chokepoints) >= 1

    # Verify explicit Deny blocks traversal when injected
    nodes = [
        GraphNodeContract(external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", is_internet_exposed=True),
        GraphNodeContract(external_id="arn:aws:s3:::blocked", node_type=NodeType.S3_BUCKET, label="blocked", is_crown_jewel=True),
    ]
    edges = [
        GraphEdgeContract(
            source_external_id="cidr:0.0.0.0/0",
            target_external_id="arn:aws:s3:::blocked",
            edge_type=EdgeType.DENIES_ACTION_ON,
            provenance=ProvenanceKind.POLICY_DERIVED,
        )
    ]
    _, blocked_paths, _ = engine.compute(nodes, edges)
    assert blocked_paths == []


def test_mitre_stix2_repository_and_evidence_distinction():
    repo = MitreStixRepository()
    techniques = repo.list_techniques()
    assert any(t.id == "T1078.004" for t in techniques)
    assert any(t.id == "T1530" for t in techniques)

    mapper = MitreMapper(repo)
    mappings = mapper.map_edges(
        [
            GraphEdgeContract(
                source_external_id="node-a",
                target_external_id="node-b",
                edge_type=EdgeType.EXPOSED_TO_INTERNET,
                provenance=ProvenanceKind.OBSERVED,
                evidence_ref="ec2:sg:1",
            ),
            GraphEdgeContract(
                source_external_id="node-b",
                target_external_id="node-c",
                edge_type=EdgeType.PRIVILEGE_ESCALATION_POSSIBLE,
                provenance=ProvenanceKind.INFERRED_POTENTIAL,
                confidence=0.75,
                evidence_ref="iam:passrole:1",
            ),
        ]
    )
    kinds = {m.technique_id: m.mapping_kind for m in mappings}
    assert kinds["T1190"] == MappingKind.DIRECTLY_OBSERVED
    assert kinds["T1098"] == MappingKind.POTENTIAL_ASSOCIATION


def test_gemini_path_explainer_grounded_and_deterministic_score_preserved():
    def _mock_create(**kwargs):
        return SimpleNamespace(
            id="int-1",
            outputs=[
                SimpleNamespace(
                    text=json.dumps(
                        {
                            "summary": "Internet traffic reaches WebAppInstanceRole and S3 bucket.",
                            "chokepoint_recommendation": "Restrict sg-0web80443 ingress.",
                            "remediation_steps": ["Remove 0.0.0.0/0 port 22 rule"],
                            "evidence_references": ["ec2:sg:sg-0web80443:ingress:0.0.0.0/0"],
                        }
                    )
                )
            ],
            usage=SimpleNamespace(total_input_tokens=100, total_output_tokens=50, total_tokens=150),
        )

    provider = GeminiProvider(
        settings=GeminiSettings(api_key="test-key"),
        client_factory=lambda _: SimpleNamespace(interactions=SimpleNamespace(create=_mock_create)),
    )
    explainer = GeminiPathExplainer(provider=provider)

    payload = build_synthetic_aws_discovery_payload()
    bundle = GraphNormalizationService().normalize(payload)
    _, paths, _ = AttackPathEngine().compute(bundle.nodes, bundle.edges)
    from app.attack_graph.contracts import AttackPathStep, AttackPathSummary

    cp = paths[0]
    summary = AttackPathSummary(
        id="path-1",
        snapshot_id="snap-1",
        path_hash=cp.path_hash,
        entry_node_id="n0",
        target_node_id="n1",
        entry_type=cp.entry_type,
        target_asset_type=cp.target_asset_type,
        hop_count=cp.hop_count,
        risk_score=cp.risk_score,
        severity=cp.severity,
        scoring_version=cp.scoring_version,
        is_validated=True,
        steps=[
            AttackPathStep(
                position=i,
                node_id=f"n{i}",
                external_id=ext,
                node_type=NodeType.EC2_INSTANCE,
                label=ext,
                edge_type=cp.edges[i].edge_type if i < len(cp.edges) else None,
                provenance=cp.edges[i].provenance if i < len(cp.edges) else None,
                evidence_ref="ec2:sg:sg-0web80443:ingress:0.0.0.0/0" if i == 0 else None,
            )
            for i, ext in enumerate(cp.node_external_ids)
        ],
    )
    expl, st = explainer.explain(summary)
    assert st == "completed"
    assert expl is not None
    assert "ec2:sg:sg-0web80443:ingress:0.0.0.0/0" in expl.evidence_references


async def _seed_tenant_user(email: str, org: str, role: str) -> tuple[str, dict[str, str]]:
    async with TestSession() as session:
        tid = str(uuid.uuid4())
        session.add(Tenant(id=tid, name=org, slug=f"{org.lower()}-{tid[:6]}"))
        u = User(
            email=email,
            hashed_password=hash_password("Pass12345!"),
            full_name=email,
            organization=org,
            tenant_id=tid,
            is_superuser=(role in {"admin", "analyst"}),
            is_active=True,
        )
        session.add(u)
        await session.commit()
        await session.refresh(u)
        token = create_access_token({"sub": str(u.id), "tenant_id": tid})
        return tid, {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_attack_graph_api_e2e_rbac_tenant_isolation_and_edge_expiry(client):
    _, viewer_hdrs = await _seed_tenant_user("viewer@t1.com", "TenantOne", "viewer")
    t1_id, analyst_hdrs = await _seed_tenant_user("analyst@t1.com", "TenantOne", "analyst")
    _, t2_hdrs = await _seed_tenant_user("analyst@t2.com", "TenantTwo", "analyst")

    # Viewer cannot trigger ingestion
    r_forbid = await client.post(
        "/api/v1/attack-graph/ingest",
        json={"mode": "synthetic_fixture"},
        headers=viewer_hdrs,
    )
    assert r_forbid.status_code == 403

    # Empty state before ingestion
    r_empty = await client.get("/api/v1/attack-graph/overview", headers=analyst_hdrs)
    assert r_empty.status_code == 200
    assert r_empty.json()["has_data"] is False

    # Analyst ingests synthetic fixture
    r_ingest = await client.post(
        "/api/v1/attack-graph/ingest",
        json={"mode": "synthetic_fixture", "account_id": "123456789012"},
        headers=analyst_hdrs,
    )
    assert r_ingest.status_code == 200
    ing_data = r_ingest.json()
    assert ing_data["source_mode"] == "synthetic_fixture"
    assert ing_data["attack_path_count"] >= 2

    # Overview, nodes, edges, identities, critical-assets, mitre, paths
    assert (await client.get("/api/v1/attack-graph/overview", headers=analyst_hdrs)).json()["has_data"] is True
    assert len((await client.get("/api/v1/attack-graph/nodes", headers=analyst_hdrs)).json()["items"]) >= 10
    assert len((await client.get("/api/v1/attack-graph/edges", headers=analyst_hdrs)).json()["items"]) >= 10
    assert len((await client.get("/api/v1/attack-graph/identities", headers=analyst_hdrs)).json()["identities"]) >= 2
    assert len((await client.get("/api/v1/attack-graph/critical-assets", headers=analyst_hdrs)).json()["items"]) >= 4
    assert len((await client.get("/api/v1/attack-graph/mitre/techniques", headers=analyst_hdrs)).json()["items"]) >= 5

    paths_resp = (await client.get("/api/v1/attack-paths", headers=analyst_hdrs)).json()["items"]
    assert len(paths_resp) >= 2
    path_id = paths_resp[0]["id"]

    detail = await client.get(f"/api/v1/attack-paths/{path_id}", headers=analyst_hdrs)
    assert detail.status_code == 200
    assert len(detail.json()["mitre_mappings"]) >= 1

    # Tenant B isolation: cannot see Tenant A's overview or path detail
    t2_ov = (await client.get("/api/v1/attack-graph/overview", headers=t2_hdrs)).json()
    assert t2_ov["has_data"] is False
    t2_detail = await client.get(f"/api/v1/attack-paths/{path_id}", headers=t2_hdrs)
    assert t2_detail.status_code == 404

    # Explain endpoint (with GEMINI_API_KEY unset returns graceful unavailable status)
    r_expl = await client.post(f"/api/v1/attack-paths/{path_id}/explain", headers=analyst_hdrs)
    assert r_expl.status_code == 200
    assert r_expl.json()["gemini_status"] in {"unavailable", "completed"}

    # Edge expiry on re-ingestion with smaller graph
    from app.attack_graph.ingestion import CloudGraphIngestionService
    from app.connectors.aws.discovery import DiscoverySnapshotPayload

    svc = CloudGraphIngestionService()
    async with TestSession() as session:
        minimal_payload = DiscoverySnapshotPayload(
            account_id="123456789012",
            caller_arn="arn:aws:sts::123456789012:assumed-role/RO/min",
            region="ap-south-1",
            source_mode="synthetic_fixture",
        )
        res2 = await svc.ingest_payload(session, tenant_id=t1_id, payload=minimal_payload)
        assert res2["edges_expired"] >= 1
        expired_edges = (
            await session.execute(
                select(GraphEdge).where(GraphEdge.tenant_id == t1_id, GraphEdge.status == "expired")
            )
        ).scalars().all()
        assert len(expired_edges) >= 1


def test_attack_graph_performance_150_nodes():
    nodes = [
        GraphNodeContract(external_id="cidr:0.0.0.0/0", node_type=NodeType.INTERNET_CIDR, label="Internet", is_internet_exposed=True)
    ]
    edges: list[GraphEdgeContract] = []
    for i in range(148):
        nodes.append(
            GraphNodeContract(
                external_id=f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i}",
                node_type=NodeType.EC2_INSTANCE,
                label=f"i-{i}",
            )
        )
        if i < 20:
            edges.append(
                GraphEdgeContract(
                    source_external_id="cidr:0.0.0.0/0",
                    target_external_id=f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i}",
                    edge_type=EdgeType.EXPOSED_TO_INTERNET,
                )
            )
    nodes.append(
        GraphNodeContract(
            external_id="arn:aws:s3:::crown-jewel",
            node_type=NodeType.S3_BUCKET,
            label="crown-jewel",
            is_crown_jewel=True,
        )
    )
    for i in range(20):
        edges.append(
            GraphEdgeContract(
                source_external_id=f"arn:aws:ec2:ap-south-1:123456789012:instance/i-{i}",
                target_external_id="arn:aws:s3:::crown-jewel",
                edge_type=EdgeType.CAN_READ,
            )
        )

    t0 = time.perf_counter()
    _, paths, _ = AttackPathEngine(max_depth=4, k_per_pair=2).compute(nodes, edges)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert len(paths) == 2
    assert elapsed_ms < 500.0
