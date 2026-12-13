"""Incident read model built from unresolved tenant-scoped security alerts."""

from collections import defaultdict
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_active_user, require_tenant_id
from app.database import get_db
from app.models.alert import Alert, AlertStatus, SeverityLevel
from app.models.user import User

router = APIRouter()

SEVERITY_RANK = {
    SeverityLevel.INFO: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


class IncidentCluster(BaseModel):
    source_ip: str
    alert_count: int
    highest_severity: SeverityLevel
    classifications: list[str]
    latest_alert_at: datetime | None


@router.get("", response_model=list[IncidentCluster])
async def list_incidents(
    minimum_alerts: int = Query(1, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Group active tenant-scoped alerts by source IP to expose investigation-ready incidents."""
    tenant_id = require_tenant_id(current_user)
    result = await db.execute(
        select(Alert).where(
            Alert.tenant_id == tenant_id,
            Alert.status != AlertStatus.RESOLVED,
        )
    )
    grouped: dict[str, list[Alert]] = defaultdict(list)
    for alert in result.scalars().all():
        grouped[alert.source_ip or "unknown"].append(alert)

    incidents = []
    for source_ip, alerts in grouped.items():
        if len(alerts) < minimum_alerts:
            continue
        incidents.append(
            IncidentCluster(
                source_ip=source_ip,
                alert_count=len(alerts),
                highest_severity=max(alerts, key=lambda item: SEVERITY_RANK[item.severity]).severity,
                classifications=sorted({item.classification for item in alerts}),
                latest_alert_at=max(
                    (item.created_at for item in alerts if item.created_at is not None),
                    default=None,
                ),
            )
        )

    return sorted(
        incidents,
        key=lambda item: (
            SEVERITY_RANK[item.highest_severity],
            item.alert_count,
            item.source_ip,
        ),
        reverse=True,
    )
