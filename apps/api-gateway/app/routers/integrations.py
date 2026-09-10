"""Authenticated third-party security event integrations."""

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.security import get_current_active_user
from app.models.user import User
from app.services.kafka_service import kafka_producer

router = APIRouter()

Provider = Literal["cloud", "marketplace", "siem", "webhook"]


class IntegrationEvent(BaseModel):
    event_type: str = Field(min_length=1, max_length=100)
    external_id: str | None = Field(default=None, max_length=200)
    payload: dict[str, Any]


class QueuedIntegrationEvent(BaseModel):
    status: Literal["queued"]
    event_id: UUID
    provider: Provider


@router.get("/catalog")
async def integration_catalog(_: User = Depends(get_current_active_user)):
    """Describe the integration families accepted by the ingestion gateway."""
    return {
        "providers": ["cloud", "marketplace", "siem", "webhook"],
        "delivery": "kafka",
        "topic": "integration-events",
    }


@router.post(
    "/events/{provider}",
    response_model=QueuedIntegrationEvent,
    status_code=status.HTTP_202_ACCEPTED,
)
async def ingest_integration_event(
    provider: Provider,
    event: IntegrationEvent,
    current_user: User = Depends(get_current_active_user),
):
    """Normalize an external event and enqueue it for asynchronous processing."""
    event_id = uuid4()
    normalized = {
        "event_id": str(event_id),
        "provider": provider,
        "tenant_id": current_user.id,
        "received_at": datetime.now(UTC).isoformat(),
        **event.model_dump(),
    }
    try:
        await kafka_producer.send(
            "integration-events",
            normalized,
            key=str(current_user.id),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Integration queue unavailable",
        ) from exc
    return QueuedIntegrationEvent(status="queued", event_id=event_id, provider=provider)
