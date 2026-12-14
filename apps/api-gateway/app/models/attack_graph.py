"""SQLAlchemy models for Cloud Zeus 2.0 Attack Graph Intelligence (11 tables)."""
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)

from app.database import Base


class GraphSnapshot(Base):
    __tablename__ = "graph_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_graph_snapshots_tenant_id_id"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    cloud_connection_id = Column(
        String(36), ForeignKey("cloud_connections.id"), nullable=True, index=True
    )
    account_id = Column(String(64), nullable=False, default="unknown", index=True)
    snapshot_version = Column(Integer, nullable=False, default=1)
    status = Column(String(32), nullable=False, default="completed", index=True)
    node_count = Column(Integer, nullable=False, default=0)
    edge_count = Column(Integer, nullable=False, default=0)
    critical_asset_count = Column(Integer, nullable=False, default=0)
    attack_path_count = Column(Integer, nullable=False, default=0)
    source_mode = Column(String(32), nullable=False, default="aws_live")
    metadata_json = Column(JSON, nullable=False, default=dict)
    started_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)


class GraphIngestionRun(Base):
    __tablename__ = "graph_ingestion_runs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_ingestion_runs_tenant_snapshot",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    cloud_connection_id = Column(
        String(36), ForeignKey("cloud_connections.id"), nullable=True, index=True
    )
    snapshot_id = Column(String(36), nullable=True, index=True)
    status = Column(String(32), nullable=False, default="running", index=True)
    services_checked = Column(JSON, nullable=False, default=list)
    nodes_upserted = Column(Integer, nullable=False, default=0)
    edges_upserted = Column(Integer, nullable=False, default=0)
    edges_expired = Column(Integer, nullable=False, default=0)
    error_summary = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)


class GraphNode(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_graph_nodes_tenant_id_id"),
        UniqueConstraint("tenant_id", "external_id", name="uq_graph_nodes_tenant_external_id"),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_nodes_tenant_snapshot",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    snapshot_id = Column(String(36), nullable=False, index=True)
    provider = Column(String(32), nullable=False, default="aws", index=True)
    account_id = Column(String(64), nullable=False, default="unknown", index=True)
    region = Column(String(64), nullable=False, default="global", index=True)
    node_type = Column(String(64), nullable=False, index=True)
    external_id = Column(String(512), nullable=False, index=True)
    label = Column(String(256), nullable=False)
    is_internet_exposed = Column(Boolean, nullable=False, default=False, index=True)
    is_privileged = Column(Boolean, nullable=False, default=False, index=True)
    is_crown_jewel = Column(Boolean, nullable=False, default=False, index=True)
    risk_tier = Column(String(32), nullable=False, default="low", index=True)
    properties = Column(JSON, nullable=False, default=dict)
    source_service = Column(String(64), nullable=False, default="aws_discovery")
    provenance = Column(String(32), nullable=False, default="observed")
    status = Column(String(32), nullable=False, default="active", index=True)
    first_seen_at = Column(DateTime(timezone=True), server_default=func.now())
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now())


class GraphEdge(Base):
    __tablename__ = "graph_edges"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_graph_edges_tenant_id_id"),
        UniqueConstraint(
            "tenant_id",
            "source_node_id",
            "target_node_id",
            "edge_type",
            name="uq_graph_edges_tenant_src_tgt_type",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_edges_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "source_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_graph_edges_tenant_source_node",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_graph_edges_tenant_target_node",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    snapshot_id = Column(String(36), nullable=False, index=True)
    source_node_id = Column(String(36), nullable=False, index=True)
    target_node_id = Column(String(36), nullable=False, index=True)
    edge_type = Column(String(64), nullable=False, index=True)
    provenance = Column(String(32), nullable=False, default="observed", index=True)
    confidence = Column(Float, nullable=False, default=1.0)
    status = Column(String(32), nullable=False, default="active", index=True)
    evidence_ref = Column(String(512), nullable=False, default="")
    policy_condition = Column(JSON, nullable=True)
    properties = Column(JSON, nullable=False, default=dict)
    first_seen_at = Column(DateTime(timezone=True), server_default=func.now())
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now())
    expired_at = Column(DateTime(timezone=True), nullable=True)


class CriticalAsset(Base):
    __tablename__ = "critical_assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "snapshot_id", "node_id", name="uq_critical_asset_tenant_snap_node"),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_critical_assets_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_critical_assets_tenant_node",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    snapshot_id = Column(String(36), nullable=False, index=True)
    node_id = Column(String(36), nullable=False, index=True)
    asset_type = Column(String(64), nullable=False, index=True)
    criticality_tier = Column(String(32), nullable=False, default="high", index=True)
    reason = Column(Text, nullable=False)
    exposure_summary = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AttackPath(Base):
    __tablename__ = "attack_paths"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_attack_paths_tenant_id_id"),
        UniqueConstraint("tenant_id", "snapshot_id", "path_hash", name="uq_attack_paths_tenant_snap_hash"),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_attack_paths_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "entry_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_paths_tenant_entry_node",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_paths_tenant_target_node",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    snapshot_id = Column(String(36), nullable=False, index=True)
    path_hash = Column(String(128), nullable=False, index=True)
    entry_node_id = Column(String(36), nullable=False, index=True)
    target_node_id = Column(String(36), nullable=False, index=True)
    entry_type = Column(String(64), nullable=False, index=True)
    target_asset_type = Column(String(64), nullable=False, index=True)
    hop_count = Column(Integer, nullable=False, default=1)
    risk_score = Column(Float, nullable=False, default=0.0, index=True)
    severity = Column(String(32), nullable=False, default="medium", index=True)
    scoring_version = Column(String(64), nullable=False, default="path-risk-v1.0.0")
    is_validated = Column(Boolean, nullable=False, default=True)
    validation_notes = Column(Text, nullable=True)
    provenance_summary = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AttackPathNode(Base):
    __tablename__ = "attack_path_nodes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_nodes_tenant_path",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_path_nodes_tenant_node",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    attack_path_id = Column(String(36), nullable=False, index=True)
    node_id = Column(String(36), nullable=False, index=True)
    position = Column(Integer, nullable=False)
    role_in_path = Column(String(32), nullable=False, default="intermediate")


class AttackPathEdge(Base):
    __tablename__ = "attack_path_edges"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_edges_tenant_path",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "edge_id"],
            ["graph_edges.tenant_id", "graph_edges.id"],
            name="fk_attack_path_edges_tenant_edge",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    attack_path_id = Column(String(36), nullable=False, index=True)
    edge_id = Column(String(36), nullable=False, index=True)
    position = Column(Integer, nullable=False)
    edge_type = Column(String(64), nullable=False)
    provenance = Column(String(32), nullable=False, default="observed")


class AttackPathAssessment(Base):
    __tablename__ = "attack_path_assessments"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_assessments_tenant_path",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    attack_path_id = Column(String(36), nullable=False, index=True)
    risk_score = Column(Float, nullable=False)
    severity = Column(String(32), nullable=False)
    scoring_version = Column(String(64), nullable=False)
    contributing_factors = Column(JSON, nullable=False, default=list)
    gemini_explanation = Column(JSON, nullable=True)
    gemini_model_id = Column(String(128), nullable=True)
    gemini_status = Column(String(32), nullable=False, default="not_requested")
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id = Column(String(32), primary_key=True)  # e.g. T1078, T1078.004
    stix_id = Column(String(128), nullable=False, unique=True)
    name = Column(String(256), nullable=False)
    tactic = Column(String(64), nullable=False, index=True)
    tactics = Column(JSON, nullable=False, default=list)
    description = Column(Text, nullable=False)
    stix_version = Column(String(64), nullable=False)
    is_subtechnique = Column(Boolean, nullable=False, default=False)
    url = Column(String(512), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now())


class MitreMapping(Base):
    __tablename__ = "mitre_mappings"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_mitre_mappings_tenant_path",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "edge_id"],
            ["graph_edges.tenant_id", "graph_edges.id"],
            name="fk_mitre_mappings_tenant_edge",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey("tenants.id"), nullable=False, index=True)
    attack_path_id = Column(String(36), nullable=True, index=True)
    edge_id = Column(String(36), nullable=True, index=True)
    technique_id = Column(String(32), ForeignKey("mitre_techniques.id"), nullable=False, index=True)
    tactic = Column(String(64), nullable=False, index=True)
    mapping_kind = Column(String(32), nullable=False, default="potential_association")
    confidence = Column(Float, nullable=False, default=0.7)
    evidence_ref = Column(String(512), nullable=False, default="")
    rationale = Column(Text, nullable=False)
    stix_version = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
