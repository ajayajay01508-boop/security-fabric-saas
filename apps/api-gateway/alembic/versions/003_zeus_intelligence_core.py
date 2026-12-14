"""Zeus Intelligence Core tables, pgvector extension, and PostgreSQL RLS policies.

Revision ID: 003_zeus_intelligence_core
Revises: 002_tenants_audit_and_cloud
Create Date: 2026-12-13
"""
from alembic import op
import sqlalchemy as sa

revision = "003_zeus_intelligence_core"
down_revision = "002_tenants_audit_and_cloud"
branch_labels = None
depends_on = None

RLS_TABLES = (
    "classification_results",
    "anomaly_results",
    "investigations",
    "investigation_evidence",
    "risk_assessments",
    "model_runs",
    "security_documents",
    "security_document_chunks",
    "security_embeddings",
)


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    if is_pg:
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.create_table(
        "classification_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("cloud_findings.id"), nullable=False),
        sa.Column("label", sa.String(64), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("calibrated_probability", sa.Float(), nullable=False),
        sa.Column("probabilities", sa.JSON(), nullable=False),
        sa.Column("model_name", sa.String(128), nullable=False),
        sa.Column("model_version", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint(
            "tenant_id", "finding_id", "model_version", name="uq_classification_tenant_finding_model"
        ),
    )
    op.create_index("ix_classification_results_tenant_id", "classification_results", ["tenant_id"])
    op.create_index("ix_classification_results_finding_id", "classification_results", ["finding_id"])

    op.create_table(
        "anomaly_results",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("cloud_findings.id"), nullable=False),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("is_anomalous", sa.Boolean(), nullable=False),
        sa.Column("detector_name", sa.String(128), nullable=False),
        sa.Column("detector_version", sa.String(64), nullable=False),
        sa.Column("feature_references", sa.JSON(), nullable=False),
        sa.Column("detected_signals", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint(
            "tenant_id", "finding_id", "detector_version", name="uq_anomaly_tenant_finding_detector"
        ),
    )
    op.create_index("ix_anomaly_results_tenant_id", "anomaly_results", ["tenant_id"])
    op.create_index("ix_anomaly_results_finding_id", "anomaly_results", ["finding_id"])

    op.create_table(
        "investigations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("cloud_findings.id"), nullable=True),
        sa.Column("incident_id", sa.String(128), nullable=True),
        sa.Column("correlation_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("structured_payload", sa.JSON(), nullable=False),
        sa.Column("model_metadata", sa.JSON(), nullable=False),
        sa.Column("confidence_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "correlation_id", name="uq_investigation_tenant_correlation"),
    )
    op.create_index("ix_investigations_tenant_id", "investigations", ["tenant_id"])
    op.create_index("ix_investigations_finding_id", "investigations", ["finding_id"])
    op.create_index("ix_investigations_incident_id", "investigations", ["incident_id"])

    op.create_table(
        "investigation_evidence",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id"), nullable=False),
        sa.Column("source_type", sa.String(64), nullable=False),
        sa.Column("source_reference", sa.String(256), nullable=False),
        sa.Column("excerpt", sa.Text(), nullable=False),
        sa.Column("correlation_reason", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_investigation_evidence_tenant_id", "investigation_evidence", ["tenant_id"])
    op.create_index("ix_investigation_evidence_investigation_id", "investigation_evidence", ["investigation_id"])

    op.create_table(
        "risk_assessments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("finding_id", sa.String(36), sa.ForeignKey("cloud_findings.id"), nullable=True),
        sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id"), nullable=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("scoring_version", sa.String(64), nullable=False),
        sa.Column("contributing_factors", sa.JSON(), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_risk_assessments_tenant_id", "risk_assessments", ["tenant_id"])
    op.create_index("ix_risk_assessments_finding_id", "risk_assessments", ["finding_id"])

    op.create_table(
        "model_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("task_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("output_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_model_runs_tenant_id", "model_runs", ["tenant_id"])

    op.create_table(
        "model_evaluations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("model_name", sa.String(128), nullable=False),
        sa.Column("model_version", sa.String(64), nullable=False),
        sa.Column("dataset_version", sa.String(64), nullable=False),
        sa.Column("macro_f1", sa.Float(), nullable=False),
        sa.Column("weighted_f1", sa.Float(), nullable=False),
        sa.Column("metrics_payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table(
        "security_documents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("source_type", sa.String(64), nullable=False),
        sa.Column("source_reference", sa.String(512), nullable=False),
        sa.Column("content_hash", sa.String(128), nullable=False),
        sa.Column("embedding_model", sa.String(128), nullable=False),
        sa.Column("embedding_version", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "content_hash", name="uq_security_doc_tenant_hash"),
    )
    op.create_index("ix_security_documents_tenant_id", "security_documents", ["tenant_id"])

    op.create_table(
        "security_document_chunks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("document_id", sa.String(36), sa.ForeignKey("security_documents.id"), nullable=False),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_hash", sa.String(128), nullable=False),
        sa.Column("source_type", sa.String(64), nullable=False),
        sa.Column("source_reference", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_security_document_chunks_tenant_id", "security_document_chunks", ["tenant_id"])
    op.create_index("ix_security_document_chunks_document_id", "security_document_chunks", ["document_id"])

    op.create_table(
        "security_embeddings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("document_id", sa.String(36), sa.ForeignKey("security_documents.id"), nullable=False),
        sa.Column("chunk_id", sa.String(36), sa.ForeignKey("security_document_chunks.id"), nullable=False),
        sa.Column("source_type", sa.String(64), nullable=False),
        sa.Column("source_reference", sa.String(512), nullable=False),
        sa.Column("content_hash", sa.String(128), nullable=False),
        sa.Column("embedding_model", sa.String(128), nullable=False),
        sa.Column("embedding_version", sa.String(64), nullable=False),
        sa.Column("embedding_dim", sa.Integer(), nullable=False, server_default="384"),
        sa.Column("embedding_vector", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_security_embeddings_tenant_id", "security_embeddings", ["tenant_id"])
    op.create_index("ix_security_embeddings_chunk_id", "security_embeddings", ["chunk_id"])

    if is_pg:
        op.execute("ALTER TABLE security_embeddings ADD COLUMN pgvector_embedding vector(384)")
        op.execute(
            "CREATE INDEX ix_security_embeddings_pgvector ON security_embeddings "
            "USING hnsw (pgvector_embedding vector_cosine_ops)"
        )
        for tbl in RLS_TABLES:
            op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY tenant_isolation_{tbl} ON {tbl} "
                "USING (tenant_id = current_setting('app.current_tenant_id', true))"
            )


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    if is_pg:
        for tbl in RLS_TABLES:
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{tbl} ON {tbl}")
            op.execute(f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY")

    for tbl in (
        "security_embeddings",
        "security_document_chunks",
        "security_documents",
        "model_evaluations",
        "model_runs",
        "risk_assessments",
        "investigation_evidence",
        "investigations",
        "anomaly_results",
        "classification_results",
    ):
        op.drop_table(tbl)
