"""Liveness and deployment-readiness endpoints."""

from fastapi import APIRouter

from app.core.config import settings

router = APIRouter()


@router.get("/health")
async def health_check():
    """Stable liveness contract used by load balancers and Kubernetes probes."""
    return {"status": "healthy", "service": "api-gateway", "version": "1.0.0"}


@router.get("/health/readiness")
async def readiness_check():
    """Report whether every required infrastructure endpoint is configured."""
    checks = {
        "database": bool(settings.DATABASE_URL),
        "kafka": bool(settings.KAFKA_BOOTSTRAP_SERVERS),
        "redis": bool(settings.REDIS_URL),
    }
    return {
        "status": "ready" if all(checks.values()) else "not_ready",
        "checks": checks,
    }
