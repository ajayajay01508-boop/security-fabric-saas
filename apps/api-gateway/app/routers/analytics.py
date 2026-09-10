"""Security analytics derived from the persisted alert stream."""

from collections import Counter

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_active_user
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
    _: User = Depends(get_current_active_user),
):
    """Return dashboard-ready alert distributions without exposing raw payloads."""
    result = await db.execute(select(Alert))
    alerts = result.scalars().all()
    classifications = Counter(alert.classification for alert in alerts)
    return ThreatDistribution(
        total_alerts=len(alerts),
        by_severity=dict(Counter(alert.severity.value for alert in alerts)),
        by_status=dict(Counter(alert.status.value for alert in alerts)),
        top_classifications=dict(classifications.most_common(10)),
    )
