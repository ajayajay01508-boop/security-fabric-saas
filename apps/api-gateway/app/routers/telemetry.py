from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any
import logging
import uuid
import time

from app.services.kafka_service import kafka_producer
from app.core.security import get_current_active_user, require_tenant_id
from app.models.user import User

router = APIRouter()
logger = logging.getLogger("telemetry")


class TelemetryEvent(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    bytes_sent: int = 0
    bytes_received: int = 0
    packets: int = 0
    duration_ms: int = 0
    flags: Optional[str] = None
    payload_sample: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class TelemetryBatch(BaseModel):
    events: list[TelemetryEvent]


@router.post("/ingest")
async def ingest_event(
    event: TelemetryEvent,
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    payload = {
        "event_id": str(uuid.uuid4()),
        "timestamp": time.time(),
        "tenant_id": tenant_id,
        "actor_user_id": current_user.id,
        **event.model_dump(),
    }
    try:
        await kafka_producer.send("raw-telemetry", payload)
    except Exception as exc:
        logger.exception("Failed to queue telemetry event")
        raise HTTPException(status_code=503, detail="Telemetry queue unavailable") from exc
    return {"status": "queued", "event_id": payload["event_id"]}


@router.post("/ingest/batch")
async def ingest_batch(
    batch: TelemetryBatch,
    current_user: User = Depends(get_current_active_user),
):
    if len(batch.events) > 1000:
        raise HTTPException(status_code=400, detail="Batch size exceeds limit of 1000")

    tenant_id = require_tenant_id(current_user)
    event_ids = []
    for event in batch.events:
        payload = {
            "event_id": str(uuid.uuid4()),
            "timestamp": time.time(),
            "tenant_id": tenant_id,
            "actor_user_id": current_user.id,
            **event.model_dump(),
        }
        try:
            await kafka_producer.send("raw-telemetry", payload)
        except Exception as exc:
            logger.exception("Failed to queue telemetry batch")
            raise HTTPException(status_code=503, detail="Telemetry queue unavailable") from exc
        event_ids.append(payload["event_id"])

    return {"status": "queued", "count": len(event_ids), "event_ids": event_ids}
