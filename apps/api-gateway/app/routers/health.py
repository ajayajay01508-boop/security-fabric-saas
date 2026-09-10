"""Liveness and bounded live dependency probes."""
import asyncio
from fastapi import APIRouter, Depends, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.services.kafka_service import kafka_producer
from app.services.redis_service import redis_client

router = APIRouter()

@router.get("/health")
async def health_check():
    return {"status": "healthy", "service": "api-gateway", "version": "1.0.0"}

async def _probe(awaitable):
    try:
        await asyncio.wait_for(awaitable, timeout=2)
        return True
    except Exception:
        return False

@router.get("/health/readiness")
async def readiness_check(response: Response, db: AsyncSession = Depends(get_db)):
    async def kafka_ready():
        if kafka_producer._producer is None:
            raise RuntimeError("Kafka is unavailable")
        await kafka_producer._producer.client.force_metadata_update()
    results = await asyncio.gather(
        _probe(db.execute(text("SELECT 1"))),
        _probe(redis_client._client.ping()),
        _probe(kafka_ready()),
    )
    checks = dict(zip(("database", "redis", "kafka"), results))
    ready = all(results)
    response.status_code = 200 if ready else 503
    return {"status": "ready" if ready else "not_ready", "checks": checks}
