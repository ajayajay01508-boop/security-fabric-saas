import uuid
from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
)
from app.database import Base


class CloudConnection(Base):
    __tablename__ = "cloud_connections"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    provider = Column(String(32), nullable=False, default="aws")
    name = Column(String(128), nullable=False)
    account_id = Column(String(64), nullable=True, index=True)
    role_arn = Column(String(256), nullable=True)
    external_id = Column(String(128), nullable=True)
    regions = Column(JSON, nullable=False, default=lambda: ["ap-south-1"])
    status = Column(String(32), nullable=False, default="not_configured", index=True)
    caller_arn = Column(String(256), nullable=True)
    permissions_status = Column(JSON, nullable=True)
    last_validated_at = Column(DateTime(timezone=True), nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class CloudFinding(Base):
    __tablename__ = "cloud_findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_fingerprint", name="uq_cloud_findings_tenant_fingerprint"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    cloud_connection_id = Column(
        String(36), ForeignKey("cloud_connections.id"), nullable=False, index=True
    )
    provider = Column(String(32), nullable=False, default="aws", index=True)
    provider_finding_id = Column(String(256), nullable=False, index=True)
    provider_service = Column(String(64), nullable=False, index=True)
    account_id = Column(String(64), nullable=False, index=True)
    region = Column(String(64), nullable=False, index=True)
    resource_id = Column(String(512), nullable=False, index=True)
    finding_type = Column(String(256), nullable=False)
    severity = Column(String(32), nullable=False, index=True)
    title = Column(String(512), nullable=False)
    description = Column(Text, nullable=True)
    first_seen_at = Column(DateTime(timezone=True), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    provider_updated_at = Column(DateTime(timezone=True), nullable=True)
    event_fingerprint = Column(String(128), nullable=False, index=True)
    source_event_reference = Column(String(512), nullable=False)
    normalized_event = Column(JSON, nullable=False)
    normalization_version = Column(String(32), nullable=False, default="ocsf-1.9.0")
    mapping_status = Column(String(32), nullable=False, default="mapped")
    evidence_reference = Column(JSON, nullable=True)
    investigation_status = Column(String(32), nullable=False, default="open")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class CloudSyncRun(Base):
    __tablename__ = "cloud_sync_runs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    cloud_connection_id = Column(
        String(36), ForeignKey("cloud_connections.id"), nullable=False, index=True
    )
    status = Column(String(32), nullable=False, default="running")
    services_checked = Column(JSON, nullable=False, default=list)
    findings_ingested = Column(Integer, nullable=False, default=0)
    findings_deduplicated = Column(Integer, nullable=False, default=0)
    error_summary = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)
