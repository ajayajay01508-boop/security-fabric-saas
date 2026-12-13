"""Kafka AIAnalysisWorker for Phase 3 versioned intelligence topics."""
from dataclasses import dataclass, field
import logging
from typing import Any
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.intelligence.orchestrator import InvestigationOrchestrator
from app.models.cloud import CloudFinding

logger = logging.getLogger("zeus-ai-worker")

KAFKA_TOPIC_ANALYSIS_REQUESTED = "findings.analysis.requested.v1"
KAFKA_TOPIC_FINDINGS_CLASSIFIED = "findings.classified.v1"
KAFKA_TOPIC_ANOMALY_DETECTED = "findings.anomaly.detected.v1"
KAFKA_TOPIC_INVESTIGATION_REQUESTED = "incidents.investigation.requested.v1"
KAFKA_TOPIC_INVESTIGATION_COMPLETED = "incidents.investigation.completed.v1"
KAFKA_TOPIC_INTELLIGENCE_FAILED = "intelligence.failed.v1"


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
    failed: int = 0
    events_published: list[tuple[str, str]] = field(default_factory=list)


class AIAnalysisWorker:
    """Consumes findings.analysis.requested.v1 and emits versioned intelligence events."""

    consumer_group = "zeus-intelligence-worker-v1"

    def __init__(
        self,
        orchestrator: InvestigationOrchestrator | None = None,
        kafka_producer: Any = None,
    ):
        self.orchestrator = orchestrator or InvestigationOrchestrator()
        self.kafka_producer = kafka_producer
        self.metrics = WorkerMetrics()

    async def _publish(self, topic: str, payload: dict[str, Any], key: str) -> None:
        self.metrics.events_published.append((topic, key))
        if self.kafka_producer is None:
            return
        try:
            await self.kafka_producer.send(topic, payload, key=key)
        except Exception as exc:
            logger.warning("Kafka publish failed on %s: %s", topic, exc)

    async def handle_message(self, db: AsyncSession, raw_event: dict[str, Any]) -> dict[str, Any]:
        self.metrics.processed += 1
        try:
            req = AnalysisRequestEvent.model_validate(raw_event)
        except Exception as exc:
            self.metrics.failed += 1
            await self._publish(
                KAFKA_TOPIC_INTELLIGENCE_FAILED,
                {"error": f"Invalid analysis request schema: {exc}", "raw": raw_event},
                key=str(raw_event.get("tenant_id") or "unknown"),
            )
            return {"status": "failed", "error": str(exc)}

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
            err = f"Finding {req.finding_id} not found for tenant {req.tenant_id}"
            await self._publish(
                KAFKA_TOPIC_INTELLIGENCE_FAILED,
                {
                    "correlation_id": req.correlation_id,
                    "tenant_id": req.tenant_id,
                    "finding_id": req.finding_id,
                    "error": err,
                },
                key=req.tenant_id,
            )
            return {"status": "failed", "error": err}

        result = await self.orchestrator.analyze_finding(
            db,
            finding,
            force_gemini=req.force_gemini,
            incident_id=req.incident_id,
        )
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
        return {"status": "completed", "investigation_id": inv_row.id}
