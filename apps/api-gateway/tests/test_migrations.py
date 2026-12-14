"""Alembic migration tests: fresh upgrade, legacy data backfill, and downgrade."""
from pathlib import Path
from alembic import command
from alembic.config import Config
import sqlalchemy as sa


def _make_config(db_path: Path) -> Config:
    root = Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_path}")
    return cfg


def test_alembic_fresh_upgrade_and_downgrade(tmp_path, monkeypatch):
    db_path = tmp_path / "fresh.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path}")
    cfg = _make_config(db_path)

    command.upgrade(cfg, "head")

    engine = sa.create_engine(f"sqlite:///{db_path}")
    insp = sa.inspect(engine)
    tables = set(insp.get_table_names())
    assert {
        "tenants",
        "audit_events",
        "users",
        "alerts",
        "subscriptions",
        "cloud_connections",
        "cloud_findings",
        "cloud_sync_runs",
    }.issubset(tables)

    command.downgrade(cfg, "001_initial")
    insp_after = sa.inspect(engine)
    tables_after = set(insp_after.get_table_names())
    assert "tenants" not in tables_after
    assert "cloud_findings" not in tables_after
    assert "users" in tables_after


def test_alembic_legacy_backfill_preserves_existing_records(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path}")
    cfg = _make_config(db_path)

    # Upgrade only to 001_initial and insert legacy rows without tenant_id
    command.upgrade(cfg, "001_initial")
    engine = sa.create_engine(f"sqlite:///{db_path}")
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO users (id, email, hashed_password, full_name, organization, is_active, is_superuser) "
                "VALUES (1, 'legacy@example.com', 'hash', 'Legacy User', 'Legacy Org', 1, 0)"
            )
        )
        conn.execute(
            sa.text(
                "INSERT INTO alerts (id, threat_id, severity, status, classification) "
                "VALUES (1, 'legacy-threat-1', 'high', 'open', 'Legacy SSH Scan')"
            )
        )

    command.upgrade(cfg, "head")

    with engine.connect() as conn:
        user_tid = conn.execute(sa.text("SELECT tenant_id FROM users WHERE id = 1")).scalar()
        alert_tid = conn.execute(sa.text("SELECT tenant_id FROM alerts WHERE id = 1")).scalar()
        tenant_slug = conn.execute(
            sa.text("SELECT slug FROM tenants WHERE id = :tid"), {"tid": user_tid}
        ).scalar()

    assert user_tid == "00000000-0000-0000-0000-000000000001"
    assert alert_tid == user_tid
    assert tenant_slug == "legacy-default"
