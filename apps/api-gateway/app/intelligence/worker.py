"""Kafka AIAnalysisWorker for Phase 3 versioned intelligence topics."""
import asyncio
from dataclasses import dataclass, field
import json
import logging
import time
from typing import Any, Callable
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.orchestrator import InvestigationOrchestrator
from app.intelligence.rls import set_pg_tenant_context
from app.models.cloud import CloudFinding
from app.models.intelligence import Investigation

logger = logging.getLogger("zeus-ai-worker")

KAFKA_TOPIC_ANALYSIS_REQUESTED = "findings.analysis.requested.v1"
KAFKA_TOPIC_FINDINGS_CLASSIFIED = "findings.classified.v1"
KAFKA_TOPIC_ANOMALY_DETECTED = "findings.anomaly.detected.v1"
KAFKA_TOPIC_INVESTIGATION_REQUESTED = "incidents.investigation.requested.v1"
KAFKA_TOPIC_INVESTIGATION_COMPLETED = "incidents.investigation.completed.v1"
KAFKA_TOPIC_INTELLIGENCE_FAILED = "intelligence.failed.v1"
KAFKA_TOPIC_INTELLIGENCE_DLQ = "intelligence.dlq.v1"


class AnalysisRequestEvent(BaseModel):
    correlation_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    finding_id: str = Field(min_length=1, max_length=64)
    incident_id: str | None = None
    force_gemini: bool = False


@dataclass
class WorkerMetrics:
    processed: int = 0
    classified: int = 0
    anomalies_detected: int = 0
    investigations_completed: int = 0
    deduplicated: int = 0
    retried: int = 0
    dlq_published: int = 0
    failed: int = 0
    events_published: list[tuple[str, str]] = field(default_factory=list)


class AIAnalysisWorker:
    """Consumes findings.analysis.requested.v1 and emits versioned intelligence events."""

    consumer_group = "zeus-intelligence-worker-v1"

    def __init__(
        self,
        orchestrator: InvestigationOrchestrator | None = None,
        kafka_producer: Any = None,
        max_retries: int = 2,
    ):
        self.orchestrator = orchestrator or InvestigationOrchestrator()
        self.kafka_producer = kafka_producer
        self.max_retries = max_retries
        self.metrics = WorkerMetrics()
        self._seen_correlation_ids: set[str] = set()

    async def _publish(self, topic: str, payload: dict[str, Any], key: str) -> None:
        self.metrics.events_published.append((topic, key))
        if self.kafka_producer is None:
            return
        try:
            if hasattr(self.kafka_producer, "send_and_wait"):
                raw_val = json.dumps(payload).encode("utf-8")
                raw_key = key.encode("utf-8") if key else None
                await self.kafka_producer.send_and_wait(topic, value=raw_val, key=raw_key)
            else:
                await self.kafka_producer.send(topic, payload, key=key)
        except Exception as exc:
            logger.warning("Kafka publish failed on %s: %s", topic, exc)

    async def handle_message(self, db: AsyncSession, raw_event: dict[str, Any]) -> dict[str, Any]:
        self.metrics.processed += 1
        try:
            req = AnalysisRequestEvent.model_validate(raw_event)
        except Exception as exc:
            self.metrics.failed += 1
            self.metrics.dlq_published += 1
            err_payload = {"error": f"Invalid analysis request schema: {exc}", "raw": raw_event}
            key = str(raw_event.get("tenant_id") or "unknown") if isinstance(raw_event, dict) else "unknown"
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_FAILED, err_payload, key=key)
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_DLQ, err_payload, key=key)
            return {"status": "failed", "error": str(exc), "dlq": True}

        dedup_key = f"{req.tenant_id}:{req.correlation_id}"
        await set_pg_tenant_context(db, req.tenant_id)
        existing_inv = (
            await db.execute(
                select(Investigation).where(
                    Investigation.tenant_id == req.tenant_id,
                    Investigation.correlation_id == req.correlation_id,
                )
            )
        ).scalar_one_or_none()
        if dedup_key in self._seen_correlation_ids or existing_inv is not None:
            self.metrics.deduplicated += 1
            self._seen_correlation_ids.add(dedup_key)
            return {
                "status": "deduplicated",
                "investigation_id": existing_inv.id if existing_inv else None,
                "correlation_id": req.correlation_id,
            }

        finding = (
            await db.execute(
                select(CloudFinding).where(
                    CloudFinding.id == req.finding_id,
                    CloudFinding.tenant_id == req.tenant_id,
                )
            )
        ).scalar_one_or_none()
        if finding is None:
            self.metrics.failed += 1
            self.metrics.dlq_published += 1
            err = f"Finding {req.finding_id} not found for tenant {req.tenant_id}"
            err_payload = {
                "correlation_id": req.correlation_id,
                "tenant_id": req.tenant_id,
                "finding_id": req.finding_id,
                "error": err,
            }
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_FAILED, err_payload, key=req.tenant_id)
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_DLQ, err_payload, key=req.tenant_id)
            return {"status": "failed", "error": err, "dlq": True}

        last_exc: Exception | None = None
        result: dict[str, Any] | None = None
        for attempt in range(self.max_retries + 1):
            try:
                await set_pg_tenant_context(db, req.tenant_id)
                result = await self.orchestrator.analyze_finding(
                    db,
                    finding,
                    force_gemini=req.force_gemini,
                    incident_id=req.incident_id,
                    correlation_id=req.correlation_id,
                )
                break
            except Exception as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    self.metrics.retried += 1
                    await asyncio.sleep(0.05 * (attempt + 1))

        if result is None:
            self.metrics.failed += 1
            self.metrics.dlq_published += 1
            err_payload = {
                "correlation_id": req.correlation_id,
                "tenant_id": req.tenant_id,
                "finding_id": req.finding_id,
                "error": f"Exhausted {self.max_retries} retries: {last_exc}",
            }
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_FAILED, err_payload, key=req.tenant_id)
            await self._publish(KAFKA_TOPIC_INTELLIGENCE_DLQ, err_payload, key=req.tenant_id)
            return {"status": "failed", "error": str(last_exc), "dlq": True}

        self._seen_correlation_ids.add(dedup_key)
        cls_row = result["classification"]
        anom_row = result["anomaly"]
        inv_row = result["investigation"]
        risk_row = result["risk_assessment"]

        self.metrics.classified += 1
        await self._publish(
            KAFKA_TOPIC_FINDINGS_CLASSIFIED,
            {
                "correlation_id": req.correlation_id,
                "tenant_id": req.tenant_id,
                "finding_id": finding.id,
                "label": cls_row.label,
                "confidence": cls_row.calibrated_probability,
                "model_version": cls_row.model_version,
            },
            key=req.tenant_id,
        )

        if anom_row.is_anomalous:
            self.metrics.anomalies_detected += 1
            await self._publish(
                KAFKA_TOPIC_ANOMALY_DETECTED,
                {
                    "correlation_id": req.correlation_id,
                    "tenant_id": req.tenant_id,
                    "finding_id": finding.id,
                    "anomaly_score": anom_row.anomaly_score,
                    "signals": anom_row.detected_signals,
                },
                key=req.tenant_id,
            )

        self.metrics.investigations_completed += 1
        await self._publish(
            KAFKA_TOPIC_INVESTIGATION_COMPLETED,
            {
                "correlation_id": req.correlation_id,
                "tenant_id": req.tenant_id,
                "finding_id": finding.id,
                "investigation_id": inv_row.id,
                "status": inv_row.status,
                "severity": inv_row.severity,
                "risk_score": risk_row.score,
            },
            key=req.tenant_id,
        )
        return {"status": "completed", "investigation_id": inv_row.id, "correlation_id": req.correlation_id}


async def consume_kafka_batch(
    *,
    bootstrap_servers: str,
    session_factory: Callable[[], Any],
    worker: AIAnalysisWorker,
    max_messages: int = 10,
    timeout_ms: int = 5000,
    group_id: str | None = None,
) -> list[dict[str, Any]]:
    """Consume up to max_messages from findings.analysis.requested.v1 using aiokafka and commit offsets."""
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

    producer = AIOKafkaProducer(bootstrap_servers=bootstrap_servers)
    consumer = AIOKafkaConsumer(
        KAFKA_TOPIC_ANALYSIS_REQUESTED,
        bootstrap_servers=bootstrap_servers,
        group_id=group_id or worker.consumer_group,
        auto_offset_reset="earliest",
        enable_auto_commit=False,
    )
    worker.kafka_producer = producer
    await producer.start()
    await consumer.start()
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    try:
        while len(results) < max_messages and time.monotonic() < deadline:
            remaining_ms = max(200, int((deadline - time.monotonic()) * 1000))
            batch = await consumer.getmany(
                timeout_ms=min(1000, remaining_ms),
                max_records=max_messages - len(results),
            )
            if not batch:
                continue
            for _tp, messages in batch.items():
                for msg in messages:
                    try:
                        payload = json.loads(msg.value.decode("utf-8"))
                    except Exception as exc:
                        worker.metrics.processed += 1
                        worker.metrics.failed += 1
                        worker.metrics.dlq_published += 1
                        err_payload = {"error": f"Malformed JSON: {exc}", "raw_bytes": repr(msg.value[:200])}
                        await worker._publish(KAFKA_TOPIC_INTELLIGENCE_FAILED, err_payload, key="unknown")
                        await worker._publish(KAFKA_TOPIC_INTELLIGENCE_DLQ, err_payload, key="unknown")
                        results.append({"status": "failed", "error": str(exc), "dlq": True})
                        continue
                    async with session_factory() as db:
                        res = await worker.handle_message(db, payload)
                        results.append(res)
                await consumer.commit()
    finally:
        await consumer.stop()
        await producer.stop()
    return results
