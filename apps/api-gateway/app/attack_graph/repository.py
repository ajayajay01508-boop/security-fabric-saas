"""Tenant-isolated PostgreSQL/SQLite repository for Attack Graph snapshots, nodes, edges, paths, and MITRE mappings."""
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_graph.contracts import (
    AttackPathFactor,
    AttackPathStep,
    AttackPathSummary,
    EdgeType,
    GraphEdgeContract,
    GraphNodeContract,
    MitreMappingContract,
    MitreTechniqueContract,
    NodeType,
    ProvenanceKind,
)
from app.attack_graph.engine import ComputedAttackPath, ComputedCriticalAsset
from app.intelligence.rls import set_pg_tenant_context
from app.models.attack_graph import (
    AttackPath,
    AttackPathAssessment,
    AttackPathEdge,
    AttackPathNode,
    CriticalAsset,
    GraphEdge,
    GraphIngestionRun,
    GraphNode,
    GraphSnapshot,
    MitreMapping,
    MitreTechnique,
)


class GraphRepository:
    """Persists and queries versioned, tenant-isolated Attack Graph data."""

    async def ensure_mitre_techniques(
        self, db: AsyncSession, techniques: list[MitreTechniqueContract]
    ) -> None:
        if not techniques:
            return
        existing_rows = (
            await db.execute(select(MitreTechnique.id))
        ).scalars().all()
        existing = set(existing_rows)
        for tech in techniques:
            if tech.id in existing:
                continue
            db.add(
                MitreTechnique(
                    id=tech.id,
                    stix_id=tech.stix_id,
                    name=tech.name,
                    tactic=tech.tactic,
                    tactics=tech.tactics,
                    description=tech.description,
                    stix_version=tech.stix_version,
                    is_subtechnique=tech.is_subtechnique,
                    url=tech.url,
                )
            )
        await db.flush()

    async def create_snapshot_and_run(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        account_id: str,
        source_mode: str,
        services_checked: list[str],
        cloud_connection_id: str | None = None,
        metadata_json: dict[str, Any] | None = None,
    ) -> tuple[GraphSnapshot, GraphIngestionRun]:
        await set_pg_tenant_context(db, tenant_id)
        max_ver = (
            await db.execute(
                select(func.coalesce(func.max(GraphSnapshot.snapshot_version), 0)).where(
                    GraphSnapshot.tenant_id == tenant_id
                )
            )
        ).scalar_one()

        snapshot = GraphSnapshot(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            cloud_connection_id=cloud_connection_id,
            account_id=account_id,
            snapshot_version=int(max_ver) + 1,
            status="running",
            source_mode=source_mode,
            metadata_json=metadata_json or {},
        )
        db.add(snapshot)
        await db.flush()

        run = GraphIngestionRun(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            cloud_connection_id=cloud_connection_id,
            snapshot_id=snapshot.id,
            status="running",
            services_checked=services_checked,
        )
        db.add(run)
        await db.flush()
        return snapshot, run

    async def upsert_nodes_and_edges(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        snapshot_id: str,
        nodes: list[GraphNodeContract],
        edges: list[GraphEdgeContract],
    ) -> tuple[dict[str, GraphNode], dict[tuple[str, str, str], GraphEdge], int]:
        await set_pg_tenant_context(db, tenant_id)
        now = datetime.now(UTC)

        existing_nodes = (
            await db.execute(select(GraphNode).where(GraphNode.tenant_id == tenant_id))
        ).scalars().all()
        node_by_ext: dict[str, GraphNode] = {n.external_id: n for n in existing_nodes}

        for nc in nodes:
            if nc.external_id in node_by_ext:
                row = node_by_ext[nc.external_id]
                row.snapshot_id = snapshot_id
                row.provider = nc.provider
                row.account_id = nc.account_id
                row.region = nc.region
                row.node_type = nc.node_type.value
                row.label = nc.label
                row.is_internet_exposed = nc.is_internet_exposed
                row.is_privileged = nc.is_privileged
                row.is_crown_jewel = nc.is_crown_jewel
                row.risk_tier = nc.risk_tier
                row.properties = nc.properties
                row.source_service = nc.source_service
                row.provenance = nc.provenance.value
                row.status = "active"
                row.last_seen_at = now
            else:
                row = GraphNode(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    snapshot_id=snapshot_id,
                    provider=nc.provider,
                    account_id=nc.account_id,
                    region=nc.region,
                    node_type=nc.node_type.value,
                    external_id=nc.external_id,
                    label=nc.label,
                    is_internet_exposed=nc.is_internet_exposed,
                    is_privileged=nc.is_privileged,
                    is_crown_jewel=nc.is_crown_jewel,
                    risk_tier=nc.risk_tier,
                    properties=nc.properties,
                    source_service=nc.source_service,
                    provenance=nc.provenance.value,
                    status="active",
                    first_seen_at=now,
                    last_seen_at=now,
                )
                db.add(row)
                node_by_ext[nc.external_id] = row

        seen_ext = {nc.external_id for nc in nodes}
        for ext_id, nrow in node_by_ext.items():
            if ext_id not in seen_ext and nrow.status == "active":
                nrow.status = "deleted"

        await db.flush()

        existing_edges = (
            await db.execute(select(GraphEdge).where(GraphEdge.tenant_id == tenant_id))
        ).scalars().all()
        edge_by_key: dict[tuple[str, str, str], GraphEdge] = {
            (e.source_node_id, e.target_node_id, e.edge_type): e for e in existing_edges
        }
        seen_edge_keys: set[tuple[str, str, str]] = set()

        for ec in edges:
            src_row = node_by_ext.get(ec.source_external_id)
            tgt_row = node_by_ext.get(ec.target_external_id)
            if src_row is None or tgt_row is None:
                continue
            ekey = (src_row.id, tgt_row.id, ec.edge_type.value)
            seen_edge_keys.add(ekey)
            if ekey in edge_by_key:
                erow = edge_by_key[ekey]
                erow.snapshot_id = snapshot_id
                erow.provenance = ec.provenance.value
                erow.confidence = ec.confidence
                erow.status = "active"
                erow.evidence_ref = ec.evidence_ref
                erow.policy_condition = ec.policy_condition
                erow.properties = ec.properties
                erow.last_seen_at = now
                erow.expired_at = None
            else:
                erow = GraphEdge(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    snapshot_id=snapshot_id,
                    source_node_id=src_row.id,
                    target_node_id=tgt_row.id,
                    edge_type=ec.edge_type.value,
                    provenance=ec.provenance.value,
                    confidence=ec.confidence,
                    status="active",
                    evidence_ref=ec.evidence_ref,
                    policy_condition=ec.policy_condition,
                    properties=ec.properties,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                db.add(erow)
                edge_by_key[ekey] = erow

        # Expire previously active edges not observed in this snapshot
        expired_count = 0
        for ekey, erow in edge_by_key.items():
            if ekey not in seen_edge_keys and erow.status == "active":
                erow.status = "expired"
                erow.expired_at = now
                expired_count += 1

        await db.flush()
        return node_by_ext, edge_by_key, expired_count

    async def persist_computed_intelligence(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        snapshot: GraphSnapshot,
        run: GraphIngestionRun,
        node_by_ext: dict[str, GraphNode],
        edge_by_key: dict[tuple[str, str, str], GraphEdge],
        critical_assets: list[ComputedCriticalAsset],
        attack_paths: list[ComputedAttackPath],
        mitre_mappings_by_path: dict[str, list[MitreMappingContract]],
        nodes_upserted: int,
        edges_upserted: int,
        edges_expired: int,
    ) -> None:
        await set_pg_tenant_context(db, tenant_id)
        now = datetime.now(UTC)

        for ca in critical_assets:
            node_row = node_by_ext.get(ca.external_id)
            if node_row is None:
                continue
            db.add(
                CriticalAsset(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    snapshot_id=snapshot.id,
                    node_id=node_row.id,
                    asset_type=ca.asset_type,
                    criticality_tier=ca.criticality_tier,
                    reason=ca.reason,
                    exposure_summary=ca.exposure_summary,
                )
            )

        for cp in attack_paths:
            entry_row = node_by_ext[cp.entry_external_id]
            target_row = node_by_ext[cp.target_external_id]
            path_row = AttackPath(
                id=str(uuid.uuid4()),
                tenant_id=tenant_id,
                snapshot_id=snapshot.id,
                path_hash=cp.path_hash,
                entry_node_id=entry_row.id,
                target_node_id=target_row.id,
                entry_type=cp.entry_type,
                target_asset_type=cp.target_asset_type,
                hop_count=cp.hop_count,
                risk_score=cp.risk_score,
                severity=cp.severity,
                scoring_version=cp.scoring_version,
                is_validated=cp.is_validated,
                validation_notes=cp.validation_notes,
                provenance_summary=cp.provenance_summary,
            )
            db.add(path_row)
            await db.flush()

            for pos, ext_id in enumerate(cp.node_external_ids):
                role = "entry" if pos == 0 else ("target" if pos == len(cp.node_external_ids) - 1 else "intermediate")
                db.add(
                    AttackPathNode(
                        id=str(uuid.uuid4()),
                        tenant_id=tenant_id,
                        attack_path_id=path_row.id,
                        node_id=node_by_ext[ext_id].id,
                        position=pos,
                        role_in_path=role,
                    )
                )

            for pos, ec in enumerate(cp.edges):
                src_id = node_by_ext[ec.source_external_id].id
                tgt_id = node_by_ext[ec.target_external_id].id
                erow = edge_by_key.get((src_id, tgt_id, ec.edge_type.value))
                if erow is None:
                    continue
                db.add(
                    AttackPathEdge(
                        id=str(uuid.uuid4()),
                        tenant_id=tenant_id,
                        attack_path_id=path_row.id,
                        edge_id=erow.id,
                        position=pos,
                        edge_type=ec.edge_type.value,
                        provenance=ec.provenance.value,
                    )
                )

            db.add(
                AttackPathAssessment(
                    id=str(uuid.uuid4()),
                    tenant_id=tenant_id,
                    attack_path_id=path_row.id,
                    risk_score=cp.risk_score,
                    severity=cp.severity,
                    scoring_version=cp.scoring_version,
                    contributing_factors=[f.model_dump() for f in cp.contributing_factors],
                    gemini_status="not_requested",
                )
            )

            for mm in mitre_mappings_by_path.get(cp.path_hash, []):
                db.add(
                    MitreMapping(
                        id=str(uuid.uuid4()),
                        tenant_id=tenant_id,
                        attack_path_id=path_row.id,
                        technique_id=mm.technique_id,
                        tactic=mm.tactic,
                        mapping_kind=mm.mapping_kind.value,
                        confidence=mm.confidence,
                        evidence_ref=mm.evidence_ref,
                        rationale=mm.rationale,
                        stix_version=mm.stix_version,
                    )
                )

        snapshot.status = "completed"
        snapshot.node_count = nodes_upserted
        snapshot.edge_count = edges_upserted
        snapshot.critical_asset_count = len(critical_assets)
        snapshot.attack_path_count = len(attack_paths)
        snapshot.completed_at = now

        run.status = "completed"
        run.nodes_upserted = nodes_upserted
        run.edges_upserted = edges_upserted
        run.edges_expired = edges_expired
        run.completed_at = now
        await db.flush()

    async def get_latest_snapshot(
        self, db: AsyncSession, tenant_id: str
    ) -> GraphSnapshot | None:
        await set_pg_tenant_context(db, tenant_id)
        return (
            await db.execute(
                select(GraphSnapshot)
                .where(GraphSnapshot.tenant_id == tenant_id, GraphSnapshot.status == "completed")
                .order_by(desc(GraphSnapshot.snapshot_version))
                .limit(1)
            )
        ).scalar_one_or_none()

    async def get_attack_path_summary(
        self, db: AsyncSession, tenant_id: str, path_id: str
    ) -> AttackPathSummary | None:
        await set_pg_tenant_context(db, tenant_id)
        path_row = (
            await db.execute(
                select(AttackPath).where(AttackPath.tenant_id == tenant_id, AttackPath.id == path_id)
            )
        ).scalar_one_or_none()
        if path_row is None:
            return None

        p_nodes = (
            await db.execute(
                select(AttackPathNode, GraphNode)
                .join(GraphNode, (GraphNode.id == AttackPathNode.node_id) & (GraphNode.tenant_id == tenant_id))
                .where(AttackPathNode.tenant_id == tenant_id, AttackPathNode.attack_path_id == path_id)
                .order_by(AttackPathNode.position)
            )
        ).all()

        p_edges = (
            await db.execute(
                select(AttackPathEdge, GraphEdge)
                .join(GraphEdge, (GraphEdge.id == AttackPathEdge.edge_id) & (GraphEdge.tenant_id == tenant_id))
                .where(AttackPathEdge.tenant_id == tenant_id, AttackPathEdge.attack_path_id == path_id)
                .order_by(AttackPathEdge.position)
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

        edge_by_pos = {pe.position: (pe, ge) for pe, ge in p_edges}
        steps: list[AttackPathStep] = []
        for pn, gn in p_nodes:
            edge_pair = edge_by_pos.get(pn.position)
            steps.append(
                AttackPathStep(
                    position=pn.position,
                    node_id=gn.id,
                    external_id=gn.external_id,
                    node_type=NodeType(gn.node_type),
                    label=gn.label,
                    edge_id=edge_pair[1].id if edge_pair else None,
                    edge_type=EdgeType(edge_pair[1].edge_type) if edge_pair else None,
                    provenance=ProvenanceKind(edge_pair[1].provenance) if edge_pair else None,
                    evidence_ref=edge_pair[1].evidence_ref if edge_pair else None,
                )
            )

        factors = [
            AttackPathFactor(**f) for f in (assess.contributing_factors if assess else [])
        ]

        return AttackPathSummary(
            id=path_row.id,
            snapshot_id=path_row.snapshot_id,
            path_hash=path_row.path_hash,
            entry_node_id=path_row.entry_node_id,
            target_node_id=path_row.target_node_id,
            entry_type=path_row.entry_type,
            target_asset_type=path_row.target_asset_type,
            hop_count=path_row.hop_count,
            risk_score=path_row.risk_score,
            severity=path_row.severity,
            scoring_version=path_row.scoring_version,
            is_validated=path_row.is_validated,
            validation_notes=path_row.validation_notes,
            provenance_summary=path_row.provenance_summary or {},
            steps=steps,
            contributing_factors=factors,
            created_at=path_row.created_at,
        )
