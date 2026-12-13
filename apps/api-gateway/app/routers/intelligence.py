"""Phase 3 Zeus Intelligence Core API routes (/api/v1/findings/*, /incidents/*, /zeus/*, /knowledge/*)."""
from datetime import datetime
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_active_user, require_tenant_id
from app.database import get_db
from app.intelligence.orchestrator import InvestigationOrchestrator
from app.intelligence.rag import DocumentIngestionService
from app.intelligence.rls import set_pg_tenant_context
from app.intelligence.schemas import (
    KnowledgeSourceCreate,
    ZeusQueryRequest,
    ZeusQueryResponse,
)
from app.models.cloud import CloudFinding
from app.models.intelligence import (
    AnomalyResult,
    ClassificationResult,
    Investigation,
    InvestigationEvidence,
    ModelEvaluation,
    ModelRun,
    RiskAssessment,
    SecurityDocument,
)
from app.models.user import User

router = APIRouter()

_DEFAULT_ORCHESTRATOR = InvestigationOrchestrator()


def get_orchestrator() -> InvestigationOrchestrator:
    return _DEFAULT_ORCHESTRATOR


class KnowledgeSourceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    title: str
    source_type: str
    source_reference: str
    content_hash: str
    embedding_model: str
    embedding_version: str
    created_at: datetime | None = None


def _serialize_classification(row: ClassificationResult | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "label": row.label,
        "confidence": row.confidence,
        "calibrated_probability": row.calibrated_probability,
        "probabilities": row.probabilities,
        "model_name": row.model_name,
        "model_version": row.model_version,
        "status": row.status,
        "error_message": row.error_message,
        "created_at": row.created_at,
    }


def _serialize_anomaly(row: AnomalyResult | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "anomaly_score": row.anomaly_score,
        "is_anomalous": row.is_anomalous,
        "detector_name": row.detector_name,
        "detector_version": row.detector_version,
        "feature_references": row.feature_references,
        "detected_signals": row.detected_signals,
        "status": row.status,
        "created_at": row.created_at,
    }


def _serialize_risk(row: RiskAssessment | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row.id,
        "score": row.score,
        "severity": row.severity,
        "scoring_version": row.scoring_version,
        "contributing_factors": row.contributing_factors,
        "evidence_references": row.evidence_references,
        "created_at": row.created_at,
    }


def _serialize_investigation(row: Investigation | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "finding_id": row.finding_id,
        "incident_id": row.incident_id,
        "correlation_id": row.correlation_id,
        "status": row.status,
        "severity": row.severity,
        "summary": row.summary,
        "structured_payload": row.structured_payload,
        "model_metadata": row.model_metadata,
        "confidence_metadata": row.confidence_metadata,
        "created_at": row.created_at,
    }


@router.post("/findings/{finding_id}/classify")
async def classify_finding_endpoint(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    finding = (
        await db.execute(
            select(CloudFinding).where(
                CloudFinding.id == finding_id,
                CloudFinding.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Cloud finding not found")
    row = await orchestrator.classify_finding(db, finding)
    return _serialize_classification(row)


@router.post("/findings/{finding_id}/analyze")
async def analyze_finding_endpoint(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    finding = (
        await db.execute(
            select(CloudFinding).where(
                CloudFinding.id == finding_id,
                CloudFinding.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Cloud finding not found")

    res = await orchestrator.analyze_finding(
        db, finding, actor_user_id=current_user.id, force_gemini=True
    )
    return {
        "finding_id": finding.id,
        "classification": _serialize_classification(res["classification"]),
        "anomaly": _serialize_anomaly(res["anomaly"]),
        "risk_assessment": _serialize_risk(res["risk_assessment"])
        if isinstance(res["risk_assessment"], RiskAssessment)
        else res["risk_assessment"].model_dump(mode="json"),
        "investigation": _serialize_investigation(res["investigation"]),
        "related_finding_ids": res["related_finding_ids"],
    }


@router.get("/findings/{finding_id}/analysis")
async def get_finding_analysis_endpoint(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    finding = (
        await db.execute(
            select(CloudFinding).where(
                CloudFinding.id == finding_id,
                CloudFinding.tenant_id == tenant_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Cloud finding not found")

    cls_row = (
        await db.execute(
            select(ClassificationResult)
            .where(
                ClassificationResult.finding_id == finding_id,
                ClassificationResult.tenant_id == tenant_id,
            )
            .order_by(desc(ClassificationResult.created_at))
        )
    ).scalar_one_or_none()
    anom_row = (
        await db.execute(
            select(AnomalyResult)
            .where(
                AnomalyResult.finding_id == finding_id,
                AnomalyResult.tenant_id == tenant_id,
            )
            .order_by(desc(AnomalyResult.created_at))
        )
    ).scalar_one_or_none()
    inv_row = (
        await db.execute(
            select(Investigation)
            .where(
                Investigation.finding_id == finding_id,
                Investigation.tenant_id == tenant_id,
            )
            .order_by(desc(Investigation.created_at))
        )
    ).scalar_one_or_none()
    risk_row = (
        await db.execute(
            select(RiskAssessment)
            .where(
                RiskAssessment.finding_id == finding_id,
                RiskAssessment.tenant_id == tenant_id,
            )
            .order_by(desc(RiskAssessment.created_at))
        )
    ).scalar_one_or_none()

    evidence_rows: list[dict[str, Any]] = []
    if inv_row is not None:
        evs = (
            await db.execute(
                select(InvestigationEvidence).where(
                    InvestigationEvidence.investigation_id == inv_row.id,
                    InvestigationEvidence.tenant_id == tenant_id,
                )
            )
        ).scalars().all()
        evidence_rows = [
            {
                "id": e.id,
                "source_type": e.source_type,
                "source_reference": e.source_reference,
                "excerpt": e.excerpt,
                "correlation_reason": e.correlation_reason,
            }
            for e in evs
        ]

    return {
        "finding_id": finding_id,
        "classification": _serialize_classification(cls_row),
        "anomaly": _serialize_anomaly(anom_row),
        "risk_assessment": _serialize_risk(risk_row),
        "investigation": _serialize_investigation(inv_row),
        "evidence": evidence_rows,
    }


@router.post("/incidents/{incident_id}/investigate")
async def investigate_incident_endpoint(
    incident_id: str,
    finding_id: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    query = select(CloudFinding).where(CloudFinding.tenant_id == tenant_id)
    if finding_id:
        query = query.where(CloudFinding.id == finding_id)
    else:
        query = query.order_by(desc(CloudFinding.created_at)).limit(1)
    finding = (await db.execute(query)).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="No cloud finding available for incident investigation")

    res = await orchestrator.analyze_finding(
        db,
        finding,
        actor_user_id=current_user.id,
        force_gemini=True,
        incident_id=incident_id,
    )
    return _serialize_investigation(res["investigation"])


@router.get("/incidents/{incident_id}/investigation")
async def get_incident_investigation_endpoint(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    inv = (
        await db.execute(
            select(Investigation)
            .where(
                Investigation.incident_id == incident_id,
                Investigation.tenant_id == tenant_id,
            )
            .order_by(desc(Investigation.created_at))
        )
    ).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=404, detail="Incident investigation not found")
    return _serialize_investigation(inv)


@router.post("/zeus/query", response_model=ZeusQueryResponse)
async def zeus_query_endpoint(
    body: ZeusQueryRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    return await orchestrator.answer_analyst_query(db, tenant_id=tenant_id, req=body)


@router.get("/zeus/health")
async def zeus_health_endpoint(
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    require_tenant_id(current_user)
    return {
        "status": "ok",
        "gemini": orchestrator.router.gemini.health_check(),
        "bert": {
            "model_name": orchestrator.bert.settings.model_name,
            "model_version": orchestrator.bert.settings.model_version,
            "ready": orchestrator.bert.is_ready,
            "error": orchestrator.bert.load_error,
        },
        "anomaly": {
            "detector_name": orchestrator.anomaly.detector_name,
            "detector_version": orchestrator.anomaly.detector_version,
            "ready": True,
        },
        "circuit_open": orchestrator.router.circuit_open,
    }


@router.get("/zeus/models")
async def zeus_models_endpoint(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    require_tenant_id(current_user)
    evals = (
        await db.execute(select(ModelEvaluation).order_by(desc(ModelEvaluation.created_at)).limit(10))
    ).scalars().all()
    return {
        "active_models": {
            "reasoning": orchestrator.router.gemini.settings.model_id,
            "classifier": f"{orchestrator.bert.settings.model_name}@{orchestrator.bert.settings.model_version}",
            "anomaly": f"{orchestrator.anomaly.detector_name}@{orchestrator.anomaly.detector_version}",
        },
        "evaluations": [
            {
                "id": e.id,
                "model_name": e.model_name,
                "model_version": e.model_version,
                "dataset_version": e.dataset_version,
                "macro_f1": e.macro_f1,
                "weighted_f1": e.weighted_f1,
                "created_at": e.created_at,
            }
            for e in evals
        ],
    }


@router.get("/zeus/usage")
async def zeus_usage_endpoint(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    orchestrator: InvestigationOrchestrator = Depends(get_orchestrator),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    runs = (
        await db.execute(
            select(ModelRun)
            .where(ModelRun.tenant_id == tenant_id)
            .order_by(desc(ModelRun.created_at))
            .limit(50)
        )
    ).scalars().all()
    return {
        "router_usage": orchestrator.router.get_usage_summary(tenant_id),
        "recent_runs": [
            {
                "id": r.id,
                "provider": r.provider,
                "model_id": r.model_id,
                "task_type": r.task_type,
                "status": r.status,
                "prompt_tokens": r.prompt_tokens,
                "output_tokens": r.output_tokens,
                "latency_ms": r.latency_ms,
                "created_at": r.created_at,
            }
            for r in runs
        ],
    }


@router.get("/knowledge/sources", response_model=list[KnowledgeSourceResponse])
async def list_knowledge_sources_endpoint(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    rows = (
        await db.execute(
            select(SecurityDocument)
            .where(SecurityDocument.tenant_id == tenant_id)
            .order_by(desc(SecurityDocument.created_at))
        )
    ).scalars().all()
    return rows


@router.post(
    "/knowledge/sources",
    response_model=KnowledgeSourceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_knowledge_source_endpoint(
    body: KnowledgeSourceCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    svc = DocumentIngestionService()
    return await svc.ingest(
        db,
        tenant_id=tenant_id,
        title=body.title,
        source_type=body.source_type,
        source_reference=body.source_reference,
        content=body.content,
    )
