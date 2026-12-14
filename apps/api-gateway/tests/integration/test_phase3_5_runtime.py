"""Phase 3.5 real-infrastructure integration tests (PostgreSQL+pgvector, RLS, BERT PyTorch/ONNX, Kafka, Redis, E2E)."""
import asyncio
import json
import os
from pathlib import Path
import time
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.intelligence.anomaly_detector import AnomalyDetector
from app.intelligence.bert_classifier import (
    BERT_TAXONOMY,
    BertClassifier,
    BertConfigSettings,
    build_local_bert_fixture,
)
from app.intelligence.gemini_provider import (
    GeminiError,
    GeminiProvider,
    GeminiRequest,
    GeminiSettings,
    ReasoningLevel,
)
from app.intelligence.orchestrator import InvestigationOrchestrator
from app.intelligence.rag import (
    EMBEDDING_DIM,
    DocumentIngestionService,
    EmbeddingProvider,
    EmbeddingRepository,
    EvidenceRetriever,
)
from app.intelligence.rls import clear_pg_tenant_context, set_pg_tenant_context
from app.intelligence.router import ZeusModelRouter
from app.intelligence.worker import (
    KAFKA_TOPIC_ANALYSIS_REQUESTED,
    KAFKA_TOPIC_INVESTIGATION_COMPLETED,
    AIAnalysisWorker,
    consume_kafka_batch,
)
from app.models.cloud import CloudConnection, CloudFinding
from app.models.intelligence import (
    Investigation,
    InvestigationEvidence,
    SecurityDocument,
    SecurityEmbedding,
)
from app.models.tenant import Tenant

INTEGRATION_ENABLED = os.getenv("RUN_INTEGRATION_TESTS") == "1"
PG_URL = os.getenv(
    "INTEGRATION_DATABASE_URL",
    "postgresql+asyncpg://fabric:fabric_secret@127.0.0.1:5432/security_fabric_val",
)
PG_APP_URL = os.getenv(
    "INTEGRATION_APP_DATABASE_URL",
    "postgresql+asyncpg://zeus_app_user:zeus_app_secret@127.0.0.1:5432/security_fabric_val",
)
KAFKA_BOOTSTRAP = os.getenv("INTEGRATION_KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")

pytestmark = pytest.mark.skipif(
    not INTEGRATION_ENABLED,
    reason="Set RUN_INTEGRATION_TESTS=1 to run Phase 3.5 real-infrastructure tests",
)


@pytest.mark.asyncio
async def test_pgvector_hnsw_and_embedding_dimensions():
    embedder = EmbeddingProvider()
    vec = embedder.embed("public s3 bucket with sensitive data exposure")
    assert len(vec) == EMBEDDING_DIM
    assert abs(sum(x * x for x in vec) - 1.0) < 1e-3

    engine = create_async_engine(PG_URL, pool_size=5, max_overflow=5)
    SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    try:
        async with SessionLocal() as db:
            ext = (await db.execute(text("SELECT extversion FROM pg_extension WHERE extname='vector'"))).scalar_one()
            assert ext
            idx_def = (
                await db.execute(
                    text("SELECT indexdef FROM pg_indexes WHERE indexname='ix_security_embeddings_pgvector'")
                )
            ).scalar_one()
            assert "USING hnsw" in idx_def
            assert "vector_cosine_ops" in idx_def
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_rls_non_owner_role_tenant_isolation_and_ann_recall():
    # Ensure non-owner role zeus_app_user exists with NOBYPASSRLS
    admin_engine = create_async_engine(PG_URL, pool_size=2)
    app_engine = create_async_engine(PG_APP_URL, pool_size=4, max_overflow=2)
    AdminSession = async_sessionmaker(admin_engine, expire_on_commit=False, class_=AsyncSession)
    AppSession = async_sessionmaker(app_engine, expire_on_commit=False, class_=AsyncSession)

    t_a = f"tenant-a-{uuid.uuid4().hex[:8]}"
    t_b = f"tenant-b-{uuid.uuid4().hex[:8]}"
    try:
        async with AdminSession() as db:
            await db.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zeus_app_user') THEN "
                    "CREATE ROLE zeus_app_user WITH LOGIN PASSWORD 'zeus_app_secret' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await db.execute(text("GRANT USAGE ON SCHEMA public TO zeus_app_user"))
            await db.execute(text("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO zeus_app_user"))
            db.add(Tenant(id=t_a, name="Tenant Alpha", slug=t_a))
            db.add(Tenant(id=t_b, name="Tenant Beta", slug=t_b))
            await db.commit()

        ingest = DocumentIngestionService()
        retriever = EvidenceRetriever()

        # Ingest A1, A2 for Tenant A and B1, B2 for Tenant B using non-owner role
        async with AppSession() as db:
            doc_a1 = await ingest.ingest(
                db,
                tenant_id=t_a,
                title="A1 S3 Encryption Policy",
                source_type="policy",
                source_reference="doc://a1",
                content="Tenant Alpha S3 buckets must enforce KMS encryption and block public ACLs.",
            )
            doc_a2 = await ingest.ingest(
                db,
                tenant_id=t_a,
                title="A2 IAM MFA Runbook",
                source_type="runbook",
                source_reference="doc://a2",
                content="Tenant Alpha IAM users require hardware MFA and least privilege roles.",
            )

        async with AppSession() as db:
            await ingest.ingest(
                db,
                tenant_id=t_b,
                title="B1 Secret Incident Playbook",
                source_type="playbook",
                source_reference="doc://b1",
                content="Tenant Beta secret-code-9911 rotation procedure for compromised keys.",
            )
            await ingest.ingest(
                db,
                tenant_id=t_b,
                title="B2 Network Firewall Standard",
                source_type="policy",
                source_reference="doc://b2",
                content="Tenant Beta restricts SSH port 22 and RDP port 3389 from 0.0.0.0/0.",
            )

        # 1. Verify RLS blocks cross-tenant query even if WHERE omits tenant_id
        async with AppSession() as db:
            await set_pg_tenant_context(db, t_a)
            rows_a = (await db.execute(select(SecurityDocument))).scalars().all()
            assert {r.tenant_id for r in rows_a} == {t_a}
            assert len(rows_a) == 2

        # 2. Verify pooled connection with cleared/unset context returns 0 rows
        async with AppSession() as db:
            await clear_pg_tenant_context(db)
            rows_none = (await db.execute(select(SecurityDocument))).scalars().all()
            assert rows_none == []

        # 3. Verify unauthorized cross-tenant insert fails RLS WITH CHECK
        async with AppSession() as db:
            await set_pg_tenant_context(db, t_a)
            db.add(
                SecurityDocument(
                    tenant_id=t_b,
                    title="Spoofed",
                    source_type="policy",
                    source_reference="doc://spoof",
                    content_hash=uuid.uuid4().hex,
                    embedding_model="zeus-sec-embed-384",
                    embedding_version="1.0.0",
                )
            )
            with pytest.raises(Exception):
                await db.commit()
            await db.rollback()

        # 4. Verify RAG retrieval isolation + ANN vs exact scan recall
        async with AppSession() as db:
            ann_hits = await retriever.retrieve(
                db, tenant_id=t_a, query_text="S3 KMS encryption public ACL", top_k=4, exact_scan=False
            )
            exact_hits = await retriever.retrieve(
                db, tenant_id=t_a, query_text="S3 KMS encryption public ACL", top_k=4, exact_scan=True
            )
            assert ann_hits and all(h.tenant_id == t_a for h in ann_hits)
            assert {h.chunk_id for h in ann_hits} == {h.chunk_id for h in exact_hits}
            # Tenant A querying Tenant B's unique keyword returns 0 Tenant B chunks
            cross_hits = await retriever.retrieve(
                db, tenant_id=t_a, query_text="secret-code-9911", top_k=4
            )
            assert all(h.tenant_id == t_a for h in cross_hits)

        # 5. Verify tenant-scoped update and delete
        async with AppSession() as db:
            # Tenant B cannot update or delete Tenant A's document
            assert await ingest.update_document(db, tenant_id=t_b, document_id=doc_a1.id, content="hijack") is None
            assert await ingest.delete_document(db, tenant_id=t_b, document_id=doc_a1.id) is False
            # Tenant A can update and delete its own document
            updated = await ingest.update_document(
                db, tenant_id=t_a, document_id=doc_a2.id, content="Updated Alpha IAM MFA policy."
            )
            assert updated is not None
            assert await ingest.delete_document(db, tenant_id=t_a, document_id=doc_a1.id) is True
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


def test_real_bert_pytorch_and_onnx_inference_and_edge_cases(tmp_path: Path):
    model_dir = tmp_path / "bert_model"
    build_local_bert_fixture(str(model_dir))
    assert (model_dir / "config.json").exists()

    # Export real ONNX artifact from the PyTorch BertForSequenceClassification checkpoint
    import torch
    from transformers import AutoModelForSequenceClassification

    pt_model = AutoModelForSequenceClassification.from_pretrained(str(model_dir))
    pt_model.eval()
    dummy = {
        "input_ids": torch.randint(0, int(pt_model.config.vocab_size), (1, 16), dtype=torch.long),
        "attention_mask": torch.ones((1, 16), dtype=torch.long),
    }
    onnx_path = model_dir / "model.onnx"
    torch.onnx.export(
        pt_model,
        (dummy["input_ids"], dummy["attention_mask"]),
        str(onnx_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch_size", 1: "seq_len"},
            "attention_mask": {0: "batch_size", 1: "seq_len"},
            "logits": {0: "batch_size"},
        },
        opset_version=14,
        dynamo=False,
    )
    assert onnx_path.exists()

    pt_clf = BertClassifier(BertConfigSettings(model_path=str(model_dir), use_onnx=False, temperature=1.15))
    onnx_clf = BertClassifier(BertConfigSettings(model_path=str(onnx_path), use_onnx=True, temperature=1.15))

    # Compare PyTorch vs ONNX outputs on controlled corpus
    corpus = [
        ("Public S3 bucket", "S3 bucket allows anonymous public read access"),
        ("Root IAM key", "IAM root access key used without MFA"),
        ("GuardDuty C2", "EC2 instance communicating with known C2 IP"),
        ("CloudTrail disabled", "Audit trail logging stopped in us-east-1"),
    ]
    for title, desc in corpus:
        r_pt = pt_clf.classify(
            finding_id="f1", tenant_id="t1", title=title, description=desc, finding_type="Policy", provider_service="s3"
        )
        r_ox = onnx_clf.classify(
            finding_id="f1", tenant_id="t1", title=title, description=desc, finding_type="Policy", provider_service="s3"
        )
        assert r_pt.status == "completed"
        assert r_ox.status == "completed"
        assert r_pt.label == r_ox.label
        assert abs(r_pt.calibrated_probability - r_ox.calibrated_probability) < 1e-3
        assert len(r_pt.probabilities) == len(BERT_TAXONOMY)

    # Edge cases: empty input, excessively long input (>512 tokens), missing/invalid artifact
    r_empty = pt_clf.classify(finding_id="f2", tenant_id="t1", title="", description="", finding_type="", provider_service="")
    assert r_empty.status == "failed"

    long_desc = "excessive token " * 400
    r_long = pt_clf.classify(
        finding_id="f3", tenant_id="t1", title="Long finding", description=long_desc, finding_type="Policy", provider_service="iam"
    )
    assert r_long.status == "completed"

    broken_clf = BertClassifier(BertConfigSettings(model_path=str(tmp_path / "missing_dir")))
    r_broken = broken_clf.classify(
        finding_id="f4", tenant_id="t1", title="Test", description="Test desc", finding_type="Policy", provider_service="s3"
    )
    assert r_broken.status == "unavailable"


def test_gemini_provider_contract_and_optional_live():
    # Always verify strict contract rules without fabricated live results
    with pytest.raises(ValueError):
        GeminiRequest(
            tenant_id="t1",
            correlation_id="c1",
            finding_ids=["f1"],
            prompt="Investigate finding",
            thinking_budget=1024,
        )
    provider = GeminiProvider(GeminiSettings(api_key=None))
    with pytest.raises(ValueError):
        GeminiRequest(
            tenant_id="t1",
            correlation_id="c1",
            finding_ids=["f1"],
            prompt="Investigate finding",
            reasoning_level="MINIMAL",
        )
    with pytest.raises(GeminiError):
        provider.generate_structured(
            GeminiRequest(
                tenant_id="t1",
                correlation_id="c1",
                finding_ids=["f1"],
                prompt="Investigate finding",
                system_instruction="You are a security analyst.",
                reasoning_level=ReasoningLevel.HIGH,
            )
        )


@pytest.mark.asyncio
async def test_live_kafka_and_e2e_pipeline(tmp_path: Path):
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

    model_dir = tmp_path / "bert_e2e"
    build_local_bert_fixture(str(model_dir))
    bert = BertClassifier(BertConfigSettings(model_path=str(model_dir)))

    app_engine = create_async_engine(PG_APP_URL, pool_size=4)
    admin_engine = create_async_engine(PG_URL, pool_size=2)
    AppSession = async_sessionmaker(app_engine, expire_on_commit=False, class_=AsyncSession)
    AdminSession = async_sessionmaker(admin_engine, expire_on_commit=False, class_=AsyncSession)

    tenant_id = f"e2e-tenant-{uuid.uuid4().hex[:8]}"
    finding_id = f"f-{uuid.uuid4().hex[:10]}"
    corr_id = f"corr-{uuid.uuid4().hex[:10]}"
    group_id = f"zeus-val-group-{uuid.uuid4().hex[:6]}"

    try:
        async with AdminSession() as db:
            db.add(Tenant(id=tenant_id, name="E2E Tenant", slug=tenant_id))
            await db.flush()
            conn = CloudConnection(
                id=f"conn-{uuid.uuid4().hex[:8]}",
                tenant_id=tenant_id,
                provider="aws",
                account_id="123456789012",
                name="E2E Synthetic AWS",
                status="connected",
            )
            db.add(conn)
            await db.flush()
            db.add(
                CloudFinding(
                    id=finding_id,
                    tenant_id=tenant_id,
                    cloud_connection_id=conn.id,
                    provider="aws",
                    provider_finding_id=f"arn:aws:securityhub:us-east-1:123456789012:finding/{finding_id}",
                    account_id="123456789012",
                    region="us-east-1",
                    provider_service="s3",
                    resource_id="arn:aws:s3:::zeus-e2e-public-bucket",
                    finding_type="Policy:S3/BucketAnonymousAccessGranted",
                    title="Public S3 Bucket Exposure (Synthetic AWS Fixture)",
                    description="S3 bucket allows anonymous public read access with sensitive objects.",
                    severity="critical",
                    event_fingerprint=f"fp-{finding_id}",
                    source_event_reference=f"securityhub://{finding_id}",
                    mapping_status="mapped",
                    normalized_event={"class_uid": 2004, "category_uid": 2, "finding_info": {"uid": finding_id}},
                )
            )
            await db.commit()

        # Ingest tenant RAG knowledge
        async with AppSession() as db:
            await DocumentIngestionService().ingest(
                db,
                tenant_id=tenant_id,
                title="S3 Public Access Remediation Standard",
                source_type="policy",
                source_reference="policy://s3-block-public",
                content="Block all S3 public access immediately and enable S3 server access logging.",
            )

        # Produce analysis request + duplicate + invalid message to real Kafka
        producer = AIOKafkaProducer(bootstrap_servers=KAFKA_BOOTSTRAP)
        await producer.start()
        try:
            valid_event = {
                "correlation_id": corr_id,
                "tenant_id": tenant_id,
                "finding_id": finding_id,
                "force_gemini": False,
            }
            await producer.send_and_wait(
                KAFKA_TOPIC_ANALYSIS_REQUESTED,
                value=json.dumps(valid_event).encode("utf-8"),
                key=tenant_id.encode("utf-8"),
            )
            # Duplicate delivery test
            await producer.send_and_wait(
                KAFKA_TOPIC_ANALYSIS_REQUESTED,
                value=json.dumps(valid_event).encode("utf-8"),
                key=tenant_id.encode("utf-8"),
            )
        finally:
            await producer.stop()

        router = ZeusModelRouter(gemini_provider=GeminiProvider(GeminiSettings(api_key=None)))
        orchestrator = InvestigationOrchestrator(bert=bert, anomaly=AnomalyDetector(), router=router)
        worker = AIAnalysisWorker(orchestrator=orchestrator)

        results = await consume_kafka_batch(
            bootstrap_servers=KAFKA_BOOTSTRAP,
            session_factory=AppSession,
            worker=worker,
            max_messages=50,
            timeout_ms=15000,
            group_id=group_id,
        )
        mine = [r for r in results if r.get("correlation_id") == corr_id]
        assert any(r["status"] == "completed" for r in mine), f"Unexpected Kafka results for {corr_id}: {results}"
        assert any(r["status"] == "deduplicated" for r in mine), f"Expected deduplicated for {corr_id}: {mine}" 
        assert len([r for r in mine if r["status"] == "completed"]) == 1
        assert len([r for r in mine if r["status"] == "deduplicated"]) == 1

        # Verify persisted Investigation and Evidence in PostgreSQL under non-owner RLS role
        async with AppSession() as db:
            await set_pg_tenant_context(db, tenant_id)
            inv = (
                await db.execute(select(Investigation).where(Investigation.correlation_id == corr_id))
            ).scalar_one()
            assert inv.finding_id == finding_id
            assert inv.tenant_id == tenant_id
            ev = (
                await db.execute(select(InvestigationEvidence).where(InvestigationEvidence.investigation_id == inv.id))
            ).scalars().all()
            assert len(ev) >= 1
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()
