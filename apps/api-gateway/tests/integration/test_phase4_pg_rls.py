"""Real PostgreSQL FORCE ROW LEVEL SECURITY integration test for Phase 4 Attack Graph tables."""
import os
import uuid
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.attack_graph.ingestion import CloudGraphIngestionService
from app.connectors.aws.fixtures import build_synthetic_aws_discovery_payload
from app.intelligence.rls import set_pg_tenant_context
from app.models.attack_graph import AttackPath, GraphEdge, GraphNode, MitreMapping
from app.models.tenant import Tenant

PG_ADMIN_URL = os.getenv(
    "ZEUS_PG_ADMIN_URL",
    "postgresql+asyncpg://fabric:fabric_secret@127.0.0.1:5432/security_fabric_val",
)
PG_APP_URL = os.getenv(
    "ZEUS_PG_APP_URL",
    "postgresql+asyncpg://zeus_app_user:zeus_app_secret@127.0.0.1:5432/security_fabric_val",
)


@pytest.mark.asyncio
async def test_phase4_postgresql_force_rls_isolation():
    admin_engine = create_async_engine(PG_ADMIN_URL)
    app_engine = create_async_engine(PG_APP_URL)
    admin_session_mk = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)
    app_session_mk = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    t1_id = str(uuid.uuid4())
    t2_id = str(uuid.uuid4())
    try:
        async with admin_session_mk() as db:
            db.add(Tenant(id=t1_id, name=f"P4-T1-{t1_id[:6]}", slug=f"p4-t1-{t1_id[:6]}"))
            db.add(Tenant(id=t2_id, name=f"P4-T2-{t2_id[:6]}", slug=f"p4-t2-{t2_id[:6]}"))
            await db.commit()

            svc = CloudGraphIngestionService()
            await svc.ingest_payload(
                db,
                tenant_id=t1_id,
                payload=build_synthetic_aws_discovery_payload(account_id="111111111111"),
            )
            await svc.ingest_payload(
                db,
                tenant_id=t2_id,
                payload=build_synthetic_aws_discovery_payload(account_id="222222222222"),
            )

        # Verify non-owner zeus_app_user with FORCE RLS sees only its own tenant rows
        async with app_session_mk() as app_db:
            await set_pg_tenant_context(app_db, t1_id)
            t1_nodes = (await app_db.execute(select(GraphNode))).scalars().all()
            t1_edges = (await app_db.execute(select(GraphEdge))).scalars().all()
            t1_paths = (await app_db.execute(select(AttackPath))).scalars().all()
            t1_mitre = (await app_db.execute(select(MitreMapping))).scalars().all()
            assert len(t1_nodes) >= 10
            assert len(t1_edges) >= 10
            assert len(t1_paths) >= 2
            assert len(t1_mitre) >= 2
            assert all(n.tenant_id == t1_id for n in t1_nodes)
            assert all(e.tenant_id == t1_id for e in t1_edges)
            assert all(p.tenant_id == t1_id for p in t1_paths)
            assert all(m.tenant_id == t1_id for m in t1_mitre)

        async with app_session_mk() as app_db:
            await set_pg_tenant_context(app_db, t2_id)
            t2_nodes = (await app_db.execute(select(GraphNode))).scalars().all()
            assert all(n.tenant_id == t2_id for n in t2_nodes)
            assert all(n.account_id == "222222222222" or n.account_id in {"external", "aws"} for n in t2_nodes)

        # Unset tenant context sees zero rows
        async with app_session_mk() as app_db:
            await app_db.execute(text("SELECT set_config('app.current_tenant_id', '', true)"))
            zero_nodes = (await app_db.execute(select(GraphNode))).scalars().all()
            assert zero_nodes == []
    finally:
        await admin_engine.dispose()
        await app_engine.dispose()
