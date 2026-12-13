"""Zeus Attack Graph Intelligence tables, composite tenant constraints, and PostgreSQL RLS policies.

Revision ID: 004_zeus_attack_graph
Revises: 003_zeus_intelligence_core
Create Date: 2026-12-13
"""
from alembic import op
import sqlalchemy as sa

revision = "004_zeus_attack_graph"
down_revision = "003_zeus_intelligence_core"
branch_labels = None
depends_on = None

RLS_TABLES = (
    "graph_snapshots",
    "graph_ingestion_runs",
    "graph_nodes",
    "graph_edges",
    "critical_assets",
    "attack_paths",
    "attack_path_nodes",
    "attack_path_edges",
    "attack_path_assessments",
    "mitre_mappings",
)


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    op.create_table(
        "graph_snapshots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("cloud_connection_id", sa.String(36), sa.ForeignKey("cloud_connections.id"), nullable=True),
        sa.Column("account_id", sa.String(64), nullable=False, server_default="unknown"),
        sa.Column("snapshot_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("status", sa.String(32), nullable=False, server_default="completed"),
        sa.Column("node_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edge_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("critical_asset_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("attack_path_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source_mode", sa.String(32), nullable=False, server_default="aws_live"),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "id", name="uq_graph_snapshots_tenant_id_id"),
    )
    op.create_index("ix_graph_snapshots_tenant_id", "graph_snapshots", ["tenant_id"])
    op.create_index("ix_graph_snapshots_account_id", "graph_snapshots", ["account_id"])

    op.create_table(
        "graph_ingestion_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("cloud_connection_id", sa.String(36), sa.ForeignKey("cloud_connections.id"), nullable=True),
        sa.Column("snapshot_id", sa.String(36), nullable=True),
        sa.Column("status", sa.String(32), nullable=False, server_default="running"),
        sa.Column("services_checked", sa.JSON(), nullable=False),
        sa.Column("nodes_upserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edges_upserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edges_expired", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_ingestion_runs_tenant_snapshot",
        ),
    )
    op.create_index("ix_graph_ingestion_runs_tenant_id", "graph_ingestion_runs", ["tenant_id"])
    op.create_index("ix_graph_ingestion_runs_snapshot_id", "graph_ingestion_runs", ["snapshot_id"])

    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False, server_default="aws"),
        sa.Column("account_id", sa.String(64), nullable=False, server_default="unknown"),
        sa.Column("region", sa.String(64), nullable=False, server_default="global"),
        sa.Column("node_type", sa.String(64), nullable=False),
        sa.Column("external_id", sa.String(512), nullable=False),
        sa.Column("label", sa.String(256), nullable=False),
        sa.Column("is_internet_exposed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_privileged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_crown_jewel", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("risk_tier", sa.String(32), nullable=False, server_default="low"),
        sa.Column("properties", sa.JSON(), nullable=False),
        sa.Column("source_service", sa.String(64), nullable=False, server_default="aws_discovery"),
        sa.Column("provenance", sa.String(32), nullable=False, server_default="observed"),
        sa.Column("status", sa.String(32), nullable=False, server_default="active"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "id", name="uq_graph_nodes_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "external_id", name="uq_graph_nodes_tenant_external_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_nodes_tenant_snapshot",
        ),
    )
    op.create_index("ix_graph_nodes_tenant_id", "graph_nodes", ["tenant_id"])
    op.create_index("ix_graph_nodes_snapshot_id", "graph_nodes", ["snapshot_id"])
    op.create_index("ix_graph_nodes_node_type", "graph_nodes", ["node_type"])

    op.create_table(
        "graph_edges",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("source_node_id", sa.String(36), nullable=False),
        sa.Column("target_node_id", sa.String(36), nullable=False),
        sa.Column("edge_type", sa.String(64), nullable=False),
        sa.Column("provenance", sa.String(32), nullable=False, server_default="observed"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column("status", sa.String(32), nullable=False, server_default="active"),
        sa.Column("evidence_ref", sa.String(512), nullable=False, server_default=""),
        sa.Column("policy_condition", sa.JSON(), nullable=True),
        sa.Column("properties", sa.JSON(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("expired_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "id", name="uq_graph_edges_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "source_node_id",
            "target_node_id",
            "edge_type",
            name="uq_graph_edges_tenant_src_tgt_type",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_graph_edges_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_graph_edges_tenant_source_node",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_graph_edges_tenant_target_node",
        ),
    )
    op.create_index("ix_graph_edges_tenant_id", "graph_edges", ["tenant_id"])
    op.create_index("ix_graph_edges_snapshot_id", "graph_edges", ["snapshot_id"])
    op.create_index("ix_graph_edges_source_node_id", "graph_edges", ["source_node_id"])
    op.create_index("ix_graph_edges_target_node_id", "graph_edges", ["target_node_id"])

    op.create_table(
        "critical_assets",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("node_id", sa.String(36), nullable=False),
        sa.Column("asset_type", sa.String(64), nullable=False),
        sa.Column("criticality_tier", sa.String(32), nullable=False, server_default="high"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("exposure_summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "snapshot_id", "node_id", name="uq_critical_asset_tenant_snap_node"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_critical_assets_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_critical_assets_tenant_node",
        ),
    )
    op.create_index("ix_critical_assets_tenant_id", "critical_assets", ["tenant_id"])
    op.create_index("ix_critical_assets_snapshot_id", "critical_assets", ["snapshot_id"])

    op.create_table(
        "attack_paths",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("snapshot_id", sa.String(36), nullable=False),
        sa.Column("path_hash", sa.String(128), nullable=False),
        sa.Column("entry_node_id", sa.String(36), nullable=False),
        sa.Column("target_node_id", sa.String(36), nullable=False),
        sa.Column("entry_type", sa.String(64), nullable=False),
        sa.Column("target_asset_type", sa.String(64), nullable=False),
        sa.Column("hop_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("severity", sa.String(32), nullable=False, server_default="medium"),
        sa.Column("scoring_version", sa.String(64), nullable=False, server_default="path-risk-v1.0.0"),
        sa.Column("is_validated", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("validation_notes", sa.Text(), nullable=True),
        sa.Column("provenance_summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "id", name="uq_attack_paths_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "snapshot_id", "path_hash", name="uq_attack_paths_tenant_snap_hash"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["graph_snapshots.tenant_id", "graph_snapshots.id"],
            name="fk_attack_paths_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "entry_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_paths_tenant_entry_node",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_paths_tenant_target_node",
        ),
    )
    op.create_index("ix_attack_paths_tenant_id", "attack_paths", ["tenant_id"])
    op.create_index("ix_attack_paths_snapshot_id", "attack_paths", ["snapshot_id"])
    op.create_index("ix_attack_paths_risk_score", "attack_paths", ["risk_score"])

    op.create_table(
        "attack_path_nodes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("attack_path_id", sa.String(36), nullable=False),
        sa.Column("node_id", sa.String(36), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("role_in_path", sa.String(32), nullable=False, server_default="intermediate"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_nodes_tenant_path",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "node_id"],
            ["graph_nodes.tenant_id", "graph_nodes.id"],
            name="fk_attack_path_nodes_tenant_node",
        ),
    )
    op.create_index("ix_attack_path_nodes_tenant_id", "attack_path_nodes", ["tenant_id"])
    op.create_index("ix_attack_path_nodes_attack_path_id", "attack_path_nodes", ["attack_path_id"])

    op.create_table(
        "attack_path_edges",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("attack_path_id", sa.String(36), nullable=False),
        sa.Column("edge_id", sa.String(36), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("edge_type", sa.String(64), nullable=False),
        sa.Column("provenance", sa.String(32), nullable=False, server_default="observed"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_edges_tenant_path",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "edge_id"],
            ["graph_edges.tenant_id", "graph_edges.id"],
            name="fk_attack_path_edges_tenant_edge",
        ),
    )
    op.create_index("ix_attack_path_edges_tenant_id", "attack_path_edges", ["tenant_id"])
    op.create_index("ix_attack_path_edges_attack_path_id", "attack_path_edges", ["attack_path_id"])

    op.create_table(
        "attack_path_assessments",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("attack_path_id", sa.String(36), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("scoring_version", sa.String(64), nullable=False),
        sa.Column("contributing_factors", sa.JSON(), nullable=False),
        sa.Column("gemini_explanation", sa.JSON(), nullable=True),
        sa.Column("gemini_model_id", sa.String(128), nullable=True),
        sa.Column("gemini_status", sa.String(32), nullable=False, server_default="not_requested"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_attack_path_assessments_tenant_path",
        ),
    )
    op.create_index("ix_attack_path_assessments_tenant_id", "attack_path_assessments", ["tenant_id"])
    op.create_index("ix_attack_path_assessments_attack_path_id", "attack_path_assessments", ["attack_path_id"])

    op.create_table(
        "mitre_techniques",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("stix_id", sa.String(128), nullable=False, unique=True),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("tactic", sa.String(64), nullable=False),
        sa.Column("tactics", sa.JSON(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("stix_version", sa.String(64), nullable=False),
        sa.Column("is_subtechnique", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("url", sa.String(512), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_mitre_techniques_tactic", "mitre_techniques", ["tactic"])

    op.create_table(
        "mitre_mappings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("attack_path_id", sa.String(36), nullable=True),
        sa.Column("edge_id", sa.String(36), nullable=True),
        sa.Column("technique_id", sa.String(32), sa.ForeignKey("mitre_techniques.id"), nullable=False),
        sa.Column("tactic", sa.String(64), nullable=False),
        sa.Column("mapping_kind", sa.String(32), nullable=False, server_default="potential_association"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.7"),
        sa.Column("evidence_ref", sa.String(512), nullable=False, server_default=""),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("stix_version", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(
            ["tenant_id", "attack_path_id"],
            ["attack_paths.tenant_id", "attack_paths.id"],
            name="fk_mitre_mappings_tenant_path",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "edge_id"],
            ["graph_edges.tenant_id", "graph_edges.id"],
            name="fk_mitre_mappings_tenant_edge",
        ),
    )
    op.create_index("ix_mitre_mappings_tenant_id", "mitre_mappings", ["tenant_id"])
    op.create_index("ix_mitre_mappings_attack_path_id", "mitre_mappings", ["attack_path_id"])
    op.create_index("ix_mitre_mappings_technique_id", "mitre_mappings", ["technique_id"])

    if is_pg:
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
        "mitre_mappings",
        "mitre_techniques",
        "attack_path_assessments",
        "attack_path_edges",
        "attack_path_nodes",
        "attack_paths",
        "critical_assets",
        "graph_edges",
        "graph_nodes",
        "graph_ingestion_runs",
        "graph_snapshots",
    ):
        op.drop_table(tbl)
