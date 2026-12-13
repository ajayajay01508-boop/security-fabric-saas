"""Add tenants, audit_events, tenant_id columns with legacy backfill, and Phase 2 cloud tables.

Revision ID: 002_tenants_audit_and_cloud
Revises: 001_initial
Create Date: 2026-12-13 04:10:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = "002_tenants_audit_and_cloud"
down_revision = "001_initial"
branch_labels = None
depends_on = None

LEGACY_TENANT_ID = "00000000-0000-0000-0000-000000000001"


def upgrade() -> None:
    # 1. tenants table
    op.create_table(
        "tenants",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("slug", sa.String(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_tenants_slug", "tenants", ["slug"], unique=True)

    # 2. audit_events table
    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("actor_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("action", sa.String(), nullable=False),
        sa.Column("resource_type", sa.String(), nullable=False),
        sa.Column("resource_id", sa.String(), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_events_tenant_id", "audit_events", ["tenant_id"])
    op.create_index("ix_audit_events_actor_user_id", "audit_events", ["actor_user_id"])
    op.create_index("ix_audit_events_action", "audit_events", ["action"])
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"])

    # 3. Add tenant_id to users & alerts (batch mode supports SQLite)
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(36), nullable=True))
        batch_op.create_index("ix_users_tenant_id", ["tenant_id"])
        batch_op.create_foreign_key("fk_users_tenant_id", "tenants", ["tenant_id"], ["id"])

    with op.batch_alter_table("alerts") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(36), nullable=True))
        batch_op.create_index("ix_alerts_tenant_id", ["tenant_id"])
        batch_op.create_foreign_key("fk_alerts_tenant_id", "tenants", ["tenant_id"], ["id"])

    # 4. Deterministic backfill for existing legacy rows (if any exist)
    conn = op.get_bind()
    existing_users = conn.execute(sa.text("SELECT COUNT(*) FROM users")).scalar() or 0
    existing_alerts = conn.execute(sa.text("SELECT COUNT(*) FROM alerts")).scalar() or 0
    if existing_users > 0 or existing_alerts > 0:
        conn.execute(
            sa.text(
                "INSERT INTO tenants (id, name, slug, is_active) "
                "VALUES (:id, :name, :slug, :is_active)"
            ),
            {
                "id": LEGACY_TENANT_ID,
                "name": "Legacy Default Workspace",
                "slug": "legacy-default",
                "is_active": True,
            },
        )
        conn.execute(
            sa.text("UPDATE users SET tenant_id = :tid WHERE tenant_id IS NULL"),
            {"tid": LEGACY_TENANT_ID},
        )
        conn.execute(
            sa.text("UPDATE alerts SET tenant_id = :tid WHERE tenant_id IS NULL"),
            {"tid": LEGACY_TENANT_ID},
        )

    # 5. Phase 2 Cloud tables
    op.create_table(
        "cloud_connections",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("account_id", sa.String(64), nullable=True),
        sa.Column("role_arn", sa.String(256), nullable=True),
        sa.Column("external_id", sa.String(128), nullable=True),
        sa.Column("regions", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("caller_arn", sa.String(256), nullable=True),
        sa.Column("permissions_status", sa.JSON(), nullable=True),
        sa.Column("last_validated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cloud_connections_tenant_id", "cloud_connections", ["tenant_id"])
    op.create_index("ix_cloud_connections_account_id", "cloud_connections", ["account_id"])
    op.create_index("ix_cloud_connections_status", "cloud_connections", ["status"])

    op.create_table(
        "cloud_findings",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("cloud_connection_id", sa.String(36), sa.ForeignKey("cloud_connections.id"), nullable=False),
        sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("provider_finding_id", sa.String(256), nullable=False),
        sa.Column("provider_service", sa.String(64), nullable=False),
        sa.Column("account_id", sa.String(64), nullable=False),
        sa.Column("region", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(512), nullable=False),
        sa.Column("finding_type", sa.String(256), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provider_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("event_fingerprint", sa.String(128), nullable=False),
        sa.Column("source_event_reference", sa.String(512), nullable=False),
        sa.Column("normalized_event", sa.JSON(), nullable=False),
        sa.Column("normalization_version", sa.String(32), nullable=False),
        sa.Column("mapping_status", sa.String(32), nullable=False),
        sa.Column("evidence_reference", sa.JSON(), nullable=True),
        sa.Column("investigation_status", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "event_fingerprint", name="uq_cloud_findings_tenant_fingerprint"),
    )
    op.create_index("ix_cloud_findings_tenant_id", "cloud_findings", ["tenant_id"])
    op.create_index("ix_cloud_findings_cloud_connection_id", "cloud_findings", ["cloud_connection_id"])
    op.create_index("ix_cloud_findings_provider_service", "cloud_findings", ["provider_service"])
    op.create_index("ix_cloud_findings_severity", "cloud_findings", ["severity"])
    op.create_index("ix_cloud_findings_event_fingerprint", "cloud_findings", ["event_fingerprint"])

    op.create_table(
        "cloud_sync_runs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("cloud_connection_id", sa.String(36), sa.ForeignKey("cloud_connections.id"), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("services_checked", sa.JSON(), nullable=False),
        sa.Column("findings_ingested", sa.Integer(), nullable=False),
        sa.Column("findings_deduplicated", sa.Integer(), nullable=False),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cloud_sync_runs_tenant_id", "cloud_sync_runs", ["tenant_id"])
    op.create_index("ix_cloud_sync_runs_cloud_connection_id", "cloud_sync_runs", ["cloud_connection_id"])


def downgrade() -> None:
    op.drop_table("cloud_sync_runs")
    op.drop_table("cloud_findings")
    op.drop_table("cloud_connections")

    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_constraint("fk_alerts_tenant_id", type_="foreignkey")
        batch_op.drop_index("ix_alerts_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("fk_users_tenant_id", type_="foreignkey")
        batch_op.drop_index("ix_users_tenant_id")
        batch_op.drop_column("tenant_id")

    op.drop_table("audit_events")
    op.drop_table("tenants")
