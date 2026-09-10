import redis.asyncio as aioredis
from app.core.config import settings
import json
import time


class RedisService:
    def __init__(self):
        self._client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)

    async def publish(self, channel: str, data: dict):
        await self._client.publish(channel, json.dumps(data))

    async def subscribe(self, channel: str):
        pubsub = self._client.pubsub()
        await pubsub.subscribe(channel)
        return pubsub

    async def set(self, key: str, value: str, ex: int = None):
        await self._client.set(key, value, ex=ex)

    async def get(self, key: str) -> str | None:
        return await self._client.get(key)

    async def get_metrics(self) -> dict:
        """Read persisted counters; leave unmeasured quantities unknown."""
        events, threats, latency = await self._client.mget(
            "metrics:events_processed", "metrics:threats_detected", "metrics:last_inference_ms"
        )
        return {
            "timestamp": time.time(),
            "events_processed": int(events) if events is not None else None,
            "threats_detected": int(threats) if threats is not None else None,
            "inference_latency_ms": float(latency) if latency is not None else None,
            "threats_per_minute": None,
            "active_connections": None,
            "kafka_lag": None,
        }

    async def close(self):
        await self._client.close()


redis_client = RedisService()
