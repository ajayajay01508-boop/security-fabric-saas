"""Security analytics derived from the tenant-scoped persisted alert stream."""

from collections import Counter

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_active_user, require_tenant_id
from app.database import get_db
from app.models.alert import Alert
from app.models.user import User

router = APIRouter()


class ThreatDistribution(BaseModel):
    total_alerts: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    top_classifications: dict[str, int]


@router.get("/threat-distribution", response_model=ThreatDistribution)
async def threat_distribution(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Return dashboard-ready tenant-scoped alert distributions without exposing raw payloads."""
    tenant_id = require_tenant_id(current_user)
    result = await db.execute(select(Alert).where(Alert.tenant_id == tenant_id))
    alerts = result.scalars().all()
    classifications = Counter(alert.classification for alert in alerts)
    return ThreatDistribution(
        total_alerts=len(alerts),
        by_severity=dict(Counter(alert.severity.value for alert in alerts)),
        by_status=dict(Counter(alert.status.value for alert in alerts)),
        top_classifications=dict(classifications.most_common(10)),
    )
