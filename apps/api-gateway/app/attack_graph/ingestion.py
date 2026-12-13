"""CloudGraphIngestionService orchestrating discovery -> normalization -> graph engine -> MITRE -> DB."""
import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_graph.builders import GraphNormalizationService
from app.attack_graph.engine import AttackPathEngine
from app.attack_graph.mitre import MitreMapper, MitreStixRepository
from app.attack_graph.repository import GraphRepository
from app.connectors.aws.discovery import AwsAttackGraphDiscovery, DiscoverySnapshotPayload
from app.connectors.aws.fixtures import build_synthetic_aws_discovery_payload
from app.connectors.aws.session import AwsCredentialProvider, AwsSessionFactory
from app.models.audit import AuditEvent
from app.models.cloud import CloudConnection
from app.routers.metrics import record_attack_graph_ingestion


class CloudGraphIngestionService:
    """Ingests AWS or synthetic discovery snapshots into versioned Attack Graph snapshots."""

    def __init__(
        self,
        repository: GraphRepository | None = None,
        normalizer: GraphNormalizationService | None = None,
        engine: AttackPathEngine | None = None,
        stix_repo: MitreStixRepository | None = None,
    ):
        self.repository = repository or GraphRepository()
        self.normalizer = normalizer or GraphNormalizationService()
        self.engine = engine or AttackPathEngine()
        self.stix_repo = stix_repo or MitreStixRepository()
        self.mitre_mapper = MitreMapper(self.stix_repo)

    async def ingest_payload(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        payload: DiscoverySnapshotPayload,
        cloud_connection_id: str | None = None,
        actor_user_id: int | None = None,
    ) -> dict[str, Any]:
        await self.repository.ensure_mitre_techniques(db, self.stix_repo.list_techniques())

        t_start = time.perf_counter()
        bundle = self.normalizer.normalize(payload)
        t_trav0 = time.perf_counter()
        critical_assets, attack_paths, chokepoints = self.engine.compute(bundle.nodes, bundle.edges)
        trav_s = time.perf_counter() - t_trav0

        mitre_by_path = {
            cp.path_hash: self.mitre_mapper.map_edges(cp.edges)
            for cp in attack_paths
        }

        snapshot, run = await self.repository.create_snapshot_and_run(
            db,
            tenant_id=tenant_id,
            account_id=payload.account_id,
            source_mode=payload.source_mode,
            services_checked=payload.services_checked,
            cloud_connection_id=cloud_connection_id,
            metadata_json={
                "region": payload.region,
                "analyzers_found": payload.analyzers_found,
                "scp_available": payload.scp_available,
                "permissions_status": payload.permissions_status,
                "errors": payload.errors,
                "chokepoints": chokepoints,
            },
        )

        node_by_ext, edge_by_key, expired_count = await self.repository.upsert_nodes_and_edges(
            db,
            tenant_id=tenant_id,
            snapshot_id=snapshot.id,
            nodes=bundle.nodes,
            edges=bundle.edges,
        )

        await self.repository.persist_computed_intelligence(
            db,
            tenant_id=tenant_id,
            snapshot=snapshot,
            run=run,
            node_by_ext=node_by_ext,
            edge_by_key=edge_by_key,
            critical_assets=critical_assets,
            attack_paths=attack_paths,
            mitre_mappings_by_path=mitre_by_path,
            nodes_upserted=len(bundle.nodes),
            edges_upserted=len(bundle.edges),
            edges_expired=expired_count,
        )

        db.add(
            AuditEvent(
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
                action="attack_graph.ingested",
                resource_type="graph_snapshot",
                resource_id=snapshot.id,
                details={
                    "source_mode": payload.source_mode,
                    "account_id": payload.account_id,
                    "nodes": len(bundle.nodes),
                    "edges": len(bundle.edges),
                    "edges_expired": expired_count,
                    "attack_paths": len(attack_paths),
                },
            )
        )
        await db.commit()
        await db.refresh(snapshot)

        record_attack_graph_ingestion(
            tenant_id=tenant_id,
            source_mode=payload.source_mode,
            duration_s=time.perf_counter() - t_start,
            traversal_s=trav_s,
            node_count=len(bundle.nodes),
            edge_count=len(bundle.edges),
            expired_count=expired_count,
            path_count=len(attack_paths),
        )
        return {
            "snapshot_id": snapshot.id,
            "snapshot_version": snapshot.snapshot_version,
            "source_mode": snapshot.source_mode,
            "account_id": snapshot.account_id,
            "node_count": snapshot.node_count,
            "edge_count": snapshot.edge_count,
            "edges_expired": expired_count,
            "critical_asset_count": snapshot.critical_asset_count,
            "attack_path_count": snapshot.attack_path_count,
            "chokepoints": chokepoints,
            "errors": payload.errors,
        }

    async def ingest_from_connection(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        conn: CloudConnection,
        actor_user_id: int | None = None,
        session_factory: AwsSessionFactory | None = None,
    ) -> dict[str, Any]:
        factory = session_factory or AwsSessionFactory(
            credential_provider=AwsCredentialProvider(
                role_arn=conn.role_arn, external_id=conn.external_id
            )
        )
        region = (conn.regions or ["ap-south-1"])[0]
        discovery = AwsAttackGraphDiscovery(factory)
        payload = discovery.collect(region=region)
        return await self.ingest_payload(
            db,
            tenant_id=tenant_id,
            payload=payload,
            cloud_connection_id=conn.id,
            actor_user_id=actor_user_id,
        )

    async def ingest_synthetic_demo(
        self,
        db: AsyncSession,
        *,
        tenant_id: str,
        account_id: str = "123456789012",
        region: str = "ap-south-1",
        actor_user_id: int | None = None,
    ) -> dict[str, Any]:
        payload = build_synthetic_aws_discovery_payload(account_id=account_id, region=region)
        return await self.ingest_payload(
            db,
            tenant_id=tenant_id,
            payload=payload,
            actor_user_id=actor_user_id,
        )
