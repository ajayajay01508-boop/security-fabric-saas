"""PostgreSQL transaction-local RLS tenant context helpers."""
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def set_pg_tenant_context(db: AsyncSession, tenant_id: str) -> None:
    """Bind app.current_tenant_id locally to the current PostgreSQL transaction."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )


async def clear_pg_tenant_context(db: AsyncSession) -> None:
    """Reset app.current_tenant_id locally (safe for pooled connections)."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(text("SELECT set_config('app.current_tenant_id', '', true)"))
