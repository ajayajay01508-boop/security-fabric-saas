"""SQLAlchemy models for Zeus Intelligence Core (Phase 3)."""
import uuid
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
)
from app.database import Base


class ClassificationResult(Base):
    __tablename__ = "classification_results"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "finding_id",
            "model_version",
            name="uq_classification_tenant_finding_model",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("cloud_findings.id"), nullable=False, index=True)
    label = Column(String(64), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    calibrated_probability = Column(Float, nullable=False)
    probabilities = Column(JSON, nullable=False, default=dict)
    model_name = Column(String(128), nullable=False)
    model_version = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="completed")
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AnomalyResult(Base):
    __tablename__ = "anomaly_results"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "finding_id",
            "detector_version",
            name="uq_anomaly_tenant_finding_detector",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("cloud_findings.id"), nullable=False, index=True)
    anomaly_score = Column(Float, nullable=False)
    is_anomalous = Column(Boolean, nullable=False, default=False)
    detector_name = Column(String(128), nullable=False)
    detector_version = Column(String(64), nullable=False)
    feature_references = Column(JSON, nullable=False, default=dict)
    detected_signals = Column(JSON, nullable=False, default=list)
    status = Column(String(32), nullable=False, default="completed")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "correlation_id",
            name="uq_investigation_tenant_correlation",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("cloud_findings.id"), nullable=True, index=True)
    incident_id = Column(String(128), nullable=True, index=True)
    correlation_id = Column(String(128), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="pending", index=True)
    severity = Column(String(32), nullable=False, default="info")
    summary = Column(Text, nullable=False, default="")
    structured_payload = Column(JSON, nullable=False, default=dict)
    model_metadata = Column(JSON, nullable=False, default=dict)
    confidence_metadata = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class InvestigationEvidence(Base):
    __tablename__ = "investigation_evidence"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    investigation_id = Column(
        String(36), ForeignKey("investigations.id"), nullable=False, index=True
    )
    source_type = Column(String(64), nullable=False)
    source_reference = Column(String(256), nullable=False)
    excerpt = Column(Text, nullable=False)
    correlation_reason = Column(String(256), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("cloud_findings.id"), nullable=True, index=True)
    investigation_id = Column(
        String(36), ForeignKey("investigations.id"), nullable=True, index=True
    )
    score = Column(Float, nullable=False)
    severity = Column(String(32), nullable=False, index=True)
    scoring_version = Column(String(64), nullable=False)
    contributing_factors = Column(JSON, nullable=False, default=list)
    evidence_references = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ModelRun(Base):
    __tablename__ = "model_runs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    provider = Column(String(64), nullable=False, index=True)
    model_id = Column(String(128), nullable=False)
    task_type = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False)
    prompt_tokens = Column(Integer, nullable=False, default=0)
    output_tokens = Column(Integer, nullable=False, default=0)
    latency_ms = Column(Float, nullable=False, default=0.0)
    error_detail = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class ModelEvaluation(Base):
    __tablename__ = "model_evaluations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    model_name = Column(String(128), nullable=False, index=True)
    model_version = Column(String(64), nullable=False)
    dataset_version = Column(String(64), nullable=False)
    macro_f1 = Column(Float, nullable=False)
    weighted_f1 = Column(Float, nullable=False)
    metrics_payload = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SecurityDocument(Base):
    __tablename__ = "security_documents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "content_hash", name="uq_security_doc_tenant_hash"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    source_type = Column(String(64), nullable=False, index=True)
    source_reference = Column(String(512), nullable=False)
    content_hash = Column(String(128), nullable=False, index=True)
    embedding_model = Column(String(128), nullable=False)
    embedding_version = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SecurityDocumentChunk(Base):
    __tablename__ = "security_document_chunks"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    document_id = Column(
        String(36), ForeignKey("security_documents.id"), nullable=False, index=True
    )
    chunk_index = Column(Integer, nullable=False)
    content = Column(Text, nullable=False)
    content_hash = Column(String(128), nullable=False, index=True)
    source_type = Column(String(64), nullable=False)
    source_reference = Column(String(512), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SecurityEmbedding(Base):
    __tablename__ = "security_embeddings"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    document_id = Column(
        String(36), ForeignKey("security_documents.id"), nullable=False, index=True
    )
    chunk_id = Column(
        String(36), ForeignKey("security_document_chunks.id"), nullable=False, index=True
    )
    source_type = Column(String(64), nullable=False)
    source_reference = Column(String(512), nullable=False)
    content_hash = Column(String(128), nullable=False)
    embedding_model = Column(String(128), nullable=False)
    embedding_version = Column(String(64), nullable=False)
    embedding_dim = Column(Integer, nullable=False, default=384)
    embedding_vector = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
