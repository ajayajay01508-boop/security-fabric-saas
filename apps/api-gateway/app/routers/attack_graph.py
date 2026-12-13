"""FastAPI routes for Cloud Zeus 2.0 Attack Graph Intelligence (/api/v1/attack-graph/* & /api/v1/attack-paths/*)."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_graph.explainer import GeminiPathExplainer
from app.attack_graph.ingestion import CloudGraphIngestionService
from app.attack_graph.mitre import MitreStixRepository
from app.attack_graph.repository import GraphRepository
from app.core.security import get_current_active_user, require_tenant_id
from app.database import get_db
from app.intelligence.rls import set_pg_tenant_context
from app.models.attack_graph import (
    AttackPath,
    AttackPathAssessment,
    CriticalAsset,
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    MitreMapping,
    MitreTechnique,
)
from app.models.cloud import CloudConnection
from app.models.user import User

router = APIRouter()

_INGESTION_SERVICE = CloudGraphIngestionService()
_REPOSITORY = GraphRepository()
_STIX_REPO = MitreStixRepository()
_EXPLAINER = GeminiPathExplainer()


def get_ingestion_service() -> CloudGraphIngestionService:
    return _INGESTION_SERVICE


def get_path_explainer() -> GeminiPathExplainer:
    return _EXPLAINER


def _require_analyst_or_admin(user: User) -> None:
    if not getattr(user, "is_superuser", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin/analyst privileges required for Attack Graph ingestion or AI explanation",
        )


class GraphIngestRequest(BaseModel):
    mode: Literal["aws_connection", "synthetic_fixture"] = "aws_connection"
    cloud_connection_id: str | None = Field(default=None, max_length=64)
    account_id: str = Field(default="123456789012", min_length=4, max_length=64)
    region: str = Field(default="ap-south-1", min_length=2, max_length=64)


@router.post("/attack-graph/ingest")
async def ingest_attack_graph(
    body: GraphIngestRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    service: CloudGraphIngestionService = Depends(get_ingestion_service),
):
    """Run read-only AWS Attack Graph discovery or clearly labelled synthetic fixture ingestion."""
    _require_analyst_or_admin(current_user)
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)

    if body.mode == "synthetic_fixture":
        return await service.ingest_synthetic_demo(
            db,
            tenant_id=tenant_id,
            account_id=body.account_id,
            region=body.region,
            actor_user_id=current_user.id,
        )

    if not body.cloud_connection_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="cloud_connection_id is required when mode='aws_connection'",
        )

    conn = (
        await db.execute(
            select(CloudConnection).where(
                CloudConnection.tenant_id == tenant_id,
                CloudConnection.id == body.cloud_connection_id,
            )
        )
    ).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud connection not found")

    return await service.ingest_from_connection(
        db,
        tenant_id=tenant_id,
        conn=conn,
        actor_user_id=current_user.id,
    )


@router.get("/attack-graph/overview")
async def get_attack_graph_overview(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Return latest Attack Graph snapshot overview for the authenticated tenant."""
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)

    snapshot = await _REPOSITORY.get_latest_snapshot(db, tenant_id)
    if snapshot is None:
        return {
            "has_data": False,
            "snapshot": None,
            "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "chokepoints": [],
            "internet_exposed_nodes": 0,
            "privileged_identities": 0,
        }

    sev_rows = (
        await db.execute(
            select(AttackPath.severity, func.count(AttackPath.id))
            .where(AttackPath.tenant_id == tenant_id, AttackPath.snapshot_id == snapshot.id)
            .group_by(AttackPath.severity)
        )
    ).all()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, cnt in sev_rows:
        if sev in sev_counts:
            sev_counts[sev] = int(cnt)

    exposed_cnt = (
        await db.execute(
            select(func.count(GraphNode.id)).where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.snapshot_id == snapshot.id,
                GraphNode.is_internet_exposed.is_(True),
            )
        )
    ).scalar_one()

    priv_cnt = (
        await db.execute(
            select(func.count(GraphNode.id)).where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.snapshot_id == snapshot.id,
                GraphNode.is_privileged.is_(True),
            )
        )
    ).scalar_one()

    return {
        "has_data": True,
        "snapshot": {
            "id": snapshot.id,
            "snapshot_version": snapshot.snapshot_version,
            "account_id": snapshot.account_id,
            "source_mode": snapshot.source_mode,
            "node_count": snapshot.node_count,
            "edge_count": snapshot.edge_count,
            "critical_asset_count": snapshot.critical_asset_count,
            "attack_path_count": snapshot.attack_path_count,
            "completed_at": snapshot.completed_at,
        },
        "severity_breakdown": sev_counts,
        "chokepoints": (snapshot.metadata_json or {}).get("chokepoints", []),
        "internet_exposed_nodes": int(exposed_cnt),
        "privileged_identities": int(priv_cnt),
    }


@router.get("/attack-graph/snapshots")
async def list_snapshots(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    rows = (
        await db.execute(
            select(GraphSnapshot)
            .where(GraphSnapshot.tenant_id == tenant_id)
            .order_by(desc(GraphSnapshot.snapshot_version))
            .offset(offset)
            .limit(limit)
        )
    ).scalars().all()
    return {
        "items": [
            {
                "id": s.id,
                "snapshot_version": s.snapshot_version,
                "account_id": s.account_id,
                "source_mode": s.source_mode,
                "status": s.status,
                "node_count": s.node_count,
                "edge_count": s.edge_count,
                "critical_asset_count": s.critical_asset_count,
                "attack_path_count": s.attack_path_count,
                "started_at": s.started_at,
                "completed_at": s.completed_at,
            }
            for s in rows
        ],
        "limit": limit,
        "offset": offset,
    }


@router.get("/attack-graph/nodes")
async def list_graph_nodes(
    node_type: str | None = None,
    exposed_only: bool = False,
    privileged_only: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    stmt = select(GraphNode).where(GraphNode.tenant_id == tenant_id, GraphNode.status == "active")
    if node_type:
        stmt = stmt.where(GraphNode.node_type == node_type)
    if exposed_only:
        stmt = stmt.where(GraphNode.is_internet_exposed.is_(True))
    if privileged_only:
        stmt = stmt.where(GraphNode.is_privileged.is_(True))
    stmt = stmt.order_by(desc(GraphNode.is_crown_jewel), desc(GraphNode.is_internet_exposed)).offset(offset).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return {
        "items": [
            {
                "id": n.id,
                "external_id": n.external_id,
                "node_type": n.node_type,
                "label": n.label,
                "account_id": n.account_id,
                "region": n.region,
                "is_internet_exposed": n.is_internet_exposed,
                "is_privileged": n.is_privileged,
                "is_crown_jewel": n.is_crown_jewel,
                "risk_tier": n.risk_tier,
                "provenance": n.provenance,
                "source_service": n.source_service,
                "properties": n.properties,
            }
            for n in rows
        ],
        "limit": limit,
        "offset": offset,
    }


@router.get("/attack-graph/edges")
async def list_graph_edges(
    edge_type: str | None = None,
    provenance: str | None = None,
    status_filter: Literal["active", "expired", "all"] = Query(default="active", alias="status"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    stmt = select(GraphEdge).where(GraphEdge.tenant_id == tenant_id)
    if status_filter != "all":
        stmt = stmt.where(GraphEdge.status == status_filter)
    if edge_type:
        stmt = stmt.where(GraphEdge.edge_type == edge_type)
    if provenance:
        stmt = stmt.where(GraphEdge.provenance == provenance)
    rows = (await db.execute(stmt.offset(offset).limit(limit))).scalars().all()
    return {
        "items": [
            {
                "id": e.id,
                "source_node_id": e.source_node_id,
                "target_node_id": e.target_node_id,
                "edge_type": e.edge_type,
                "provenance": e.provenance,
                "confidence": e.confidence,
                "status": e.status,
                "evidence_ref": e.evidence_ref,
                "properties": e.properties,
            }
            for e in rows
        ],
        "limit": limit,
        "offset": offset,
    }


@router.get("/attack-graph/identities")
async def list_identity_intelligence(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    id_types = {"iam_user", "iam_role", "iam_group", "external_principal", "service_principal"}
    identities = (
        await db.execute(
            select(GraphNode)
            .where(GraphNode.tenant_id == tenant_id, GraphNode.node_type.in_(id_types))
            .order_by(desc(GraphNode.is_privileged), GraphNode.label)
        )
    ).scalars().all()

    esc_edges = (
        await db.execute(
            select(GraphEdge).where(
                GraphEdge.tenant_id == tenant_id,
                GraphEdge.status == "active",
                GraphEdge.edge_type.in_(
                    ["privilege_escalation_possible", "cross_account_trust", "can_assume"]
                ),
            )
        )
    ).scalars().all()

    return {
        "identities": [
            {
                "id": n.id,
                "external_id": n.external_id,
                "node_type": n.node_type,
                "label": n.label,
                "is_privileged": n.is_privileged,
                "is_internet_exposed": n.is_internet_exposed,
                "risk_tier": n.risk_tier,
                "properties": n.properties,
            }
            for n in identities
        ],
        "trust_and_escalation_edges": [
            {
                "id": e.id,
                "source_node_id": e.source_node_id,
                "target_node_id": e.target_node_id,
                "edge_type": e.edge_type,
                "provenance": e.provenance,
                "confidence": e.confidence,
                "evidence_ref": e.evidence_ref,
            }
            for e in esc_edges
        ],
    }


@router.get("/attack-graph/critical-assets")
async def list_critical_assets(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    snapshot = await _REPOSITORY.get_latest_snapshot(db, tenant_id)
    if snapshot is None:
        return {"items": [], "limit": limit, "offset": offset}

    rows = (
        await db.execute(
            select(CriticalAsset, GraphNode)
            .join(GraphNode, (GraphNode.id == CriticalAsset.node_id) & (GraphNode.tenant_id == tenant_id))
            .where(CriticalAsset.tenant_id == tenant_id, CriticalAsset.snapshot_id == snapshot.id)
            .offset(offset)
            .limit(limit)
        )
    ).all()

    return {
        "items": [
            {
                "id": ca.id,
                "node_id": ca.node_id,
                "external_id": gn.external_id,
                "label": gn.label,
                "asset_type": ca.asset_type,
                "criticality_tier": ca.criticality_tier,
                "reason": ca.reason,
                "exposure_summary": ca.exposure_summary,
            }
            for ca, gn in rows
        ],
        "limit": limit,
        "offset": offset,
    }


@router.get("/attack-graph/mitre/techniques")
async def list_mitre_techniques(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    techniques = _STIX_REPO.list_techniques()
    mapping_counts = (
        await db.execute(
            select(MitreMapping.technique_id, MitreMapping.mapping_kind, func.count(MitreMapping.id))
            .where(MitreMapping.tenant_id == tenant_id)
            .group_by(MitreMapping.technique_id, MitreMapping.mapping_kind)
        )
    ).all()
    counts_by_tech: dict[str, dict[str, int]] = {}
    for tid, kind, cnt in mapping_counts:
        counts_by_tech.setdefault(tid, {})[kind] = int(cnt)

    return {
        "stix_version": techniques[0].stix_version if techniques else "",
        "items": [
            {
                **t.model_dump(),
                "tenant_mappings": counts_by_tech.get(t.id, {}),
            }
            for t in techniques
        ],
    }


@router.get("/attack-paths")
async def list_attack_paths(
    severity: str | None = None,
    min_score: float = Query(default=0.0, ge=0.0, le=100.0),
    entry_type: str | None = None,
    target_asset_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    snapshot = await _REPOSITORY.get_latest_snapshot(db, tenant_id)
    if snapshot is None:
        return {"items": [], "limit": limit, "offset": offset}

    stmt = select(AttackPath).where(
        AttackPath.tenant_id == tenant_id,
        AttackPath.snapshot_id == snapshot.id,
        AttackPath.risk_score >= min_score,
    )
    if severity:
        stmt = stmt.where(AttackPath.severity == severity.lower())
    if entry_type:
        stmt = stmt.where(AttackPath.entry_type == entry_type)
    if target_asset_type:
        stmt = stmt.where(AttackPath.target_asset_type == target_asset_type)

    rows = (
        await db.execute(
            stmt.order_by(desc(AttackPath.risk_score), AttackPath.hop_count).offset(offset).limit(limit)
        )
    ).scalars().all()

    summaries = []
    for row in rows:
        s = await _REPOSITORY.get_attack_path_summary(db, tenant_id, row.id)
        if s is not None:
            summaries.append(s.model_dump())

    return {"items": summaries, "limit": limit, "offset": offset}


@router.get("/attack-paths/{path_id}")
async def get_attack_path_detail(
    path_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)
    summary = await _REPOSITORY.get_attack_path_summary(db, tenant_id, path_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack path not found")

    mitre_rows = (
        await db.execute(
            select(MitreMapping, MitreTechnique)
            .join(MitreTechnique, MitreTechnique.id == MitreMapping.technique_id)
            .where(MitreMapping.tenant_id == tenant_id, MitreMapping.attack_path_id == path_id)
        )
    ).all()

    assess = (
        await db.execute(
            select(AttackPathAssessment)
            .where(AttackPathAssessment.tenant_id == tenant_id, AttackPathAssessment.attack_path_id == path_id)
            .order_by(desc(AttackPathAssessment.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()

    return {
        "path": summary.model_dump(),
        "mitre_mappings": [
            {
                "technique_id": mm.technique_id,
                "technique_name": mt.name,
                "tactic": mm.tactic,
                "mapping_kind": mm.mapping_kind,
                "confidence": mm.confidence,
                "evidence_ref": mm.evidence_ref,
                "rationale": mm.rationale,
                "stix_version": mm.stix_version,
                "url": mt.url,
            }
            for mm, mt in mitre_rows
        ],
        "gemini_explanation": assess.gemini_explanation if assess else None,
        "gemini_status": assess.gemini_status if assess else "not_requested",
        "gemini_model_id": assess.gemini_model_id if assess else None,
    }


@router.post("/attack-paths/{path_id}/explain")
async def explain_attack_path(
    path_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    explainer: GeminiPathExplainer = Depends(get_path_explainer),
):
    """Generate a grounded Gemini 4 Hydrogen explanation for an existing attack path (never alters score)."""
    _require_analyst_or_admin(current_user)
    tenant_id = require_tenant_id(current_user)
    await set_pg_tenant_context(db, tenant_id)

    summary = await _REPOSITORY.get_attack_path_summary(db, tenant_id, path_id)
    if summary is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Attack path not found")

    mitre_rows = (
        await db.execute(
            select(MitreMapping)
            .where(MitreMapping.tenant_id == tenant_id, MitreMapping.attack_path_id == path_id)
        )
    ).scalars().all()
    mitre_payload = [
        {
            "technique_id": m.technique_id,
            "tactic": m.tactic,
            "mapping_kind": m.mapping_kind,
            "evidence_ref": m.evidence_ref,
        }
        for m in mitre_rows
    ]

    explanation, gen_status = explainer.explain(summary, mitre_techniques=mitre_payload)

    assess = (
        await db.execute(
            select(AttackPathAssessment)
            .where(AttackPathAssessment.tenant_id == tenant_id, AttackPathAssessment.attack_path_id == path_id)
            .order_by(desc(AttackPathAssessment.created_at))
            .limit(1)
        )
    ).scalar_one_or_none()
    if assess is not None:
        assess.gemini_status = gen_status
        if explanation is not None:
            assess.gemini_explanation = explanation.model_dump(mode="json")
            assess.gemini_model_id = explanation.model_id
        await db.commit()

    return {
        "attack_path_id": path_id,
        "gemini_status": gen_status,
        "explanation": explanation.model_dump(mode="json") if explanation else None,
    }
