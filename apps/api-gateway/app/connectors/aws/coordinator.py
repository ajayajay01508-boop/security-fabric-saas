"""AWS synchronization coordinator: STS validation -> collectors -> OCSF 1.9.0 -> Kafka -> DB."""
from datetime import UTC, datetime
import logging
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.aws.collectors import (
    AwsCloudTrailConnector,
    AwsConfigConnector,
    AwsGuardDutyConnector,
    AwsSecurityHubConnector,
)
from app.connectors.aws.session import (
    AwsCredentialProvider,
    AwsIdentityValidator,
    AwsSessionFactory,
)
from app.models.audit import AuditEvent
from app.models.cloud import CloudConnection, CloudFinding, CloudSyncRun
from app.normalization.ocsf import AwsEventNormalizer

logger = logging.getLogger("aws-sync")

KAFKA_TOPIC_RAW = "cloud.raw.v1"
KAFKA_TOPIC_NORMALIZED = "cloud.normalized.v1"
KAFKA_TOPIC_FINDINGS = "findings.detected.v1"
KAFKA_TOPIC_SYNC_STATUS = "cloud.sync.status.v1"
KAFKA_TOPIC_DLQ = "cloud.dlq.v1"


async def _publish_kafka_safe(producer: Any, topic: str, payload: dict[str, Any], key: str) -> None:
    if producer is None:
        return
    try:
        await producer.send(topic, payload, key=key)
    except Exception as exc:
        logger.warning("Kafka publish failed for %s: %s", topic, exc)


class AwsSyncCoordinator:
    """Coordinates read-only AWS collection, OCSF normalization, Kafka emission, and idempotent persistence."""

    def __init__(
        self,
        session_factory: AwsSessionFactory | None = None,
        normalizer: AwsEventNormalizer | None = None,
        kafka_producer: Any = None,
    ):
        self.session_factory = session_factory
        self.normalizer = normalizer or AwsEventNormalizer()
        self.kafka_producer = kafka_producer

    def _factory_for_connection(self, conn: CloudConnection) -> AwsSessionFactory:
        if self.session_factory is not None:
            return self.session_factory
        provider = AwsCredentialProvider(role_arn=conn.role_arn, external_id=conn.external_id)
        return AwsSessionFactory(credential_provider=provider)

    async def validate_connection(
        self,
        db: AsyncSession,
        conn: CloudConnection,
        actor_user_id: int | None = None,
    ) -> CloudConnection:
        factory = self._factory_for_connection(conn)
        validator = AwsIdentityValidator(factory)
        region = (conn.regions or ["ap-south-1"])[0]
        identity, err = validator.validate(region_name=region)

        now = datetime.now(UTC)
        conn.last_validated_at = now
        if identity is not None:
            conn.account_id = identity.account_id
            conn.caller_arn = identity.arn
            conn.status = "connected"
            conn.last_error = None
        else:
            conn.status = "error"
            conn.last_error = err

        db.add(
            AuditEvent(
                tenant_id=conn.tenant_id,
                actor_user_id=actor_user_id,
                action="cloud.aws.connection_validated",
                resource_type="cloud_connection",
                resource_id=conn.id,
                details={"status": conn.status, "account_id": conn.account_id, "error": err},
            )
        )
        await db.commit()
        await db.refresh(conn)
        return conn

    async def sync_connection(
        self,
        db: AsyncSession,
        conn: CloudConnection,
        actor_user_id: int | None = None,
    ) -> CloudSyncRun:
        factory = self._factory_for_connection(conn)
        validator = AwsIdentityValidator(factory)
        regions = conn.regions or ["ap-south-1"]

        sync_run = CloudSyncRun(
            tenant_id=conn.tenant_id,
            cloud_connection_id=conn.id,
            status="running",
            services_checked=[],
            findings_ingested=0,
            findings_deduplicated=0,
        )
        db.add(sync_run)
        conn.status = "synchronizing"
        await db.flush()

        identity, err = validator.validate(region_name=regions[0])
        if identity is None:
            conn.status = "error"
            conn.last_error = err
            sync_run.status = "failed"
            sync_run.error_summary = err
            sync_run.completed_at = datetime.now(UTC)
            await _publish_kafka_safe(
                self.kafka_producer,
                KAFKA_TOPIC_SYNC_STATUS,
                {"tenant_id": conn.tenant_id, "connection_id": conn.id, "status": "failed", "error": err},
                key=conn.tenant_id,
            )
            await db.commit()
            await db.refresh(sync_run)
            return sync_run

        conn.account_id = identity.account_id
        conn.caller_arn = identity.arn
        conn.last_validated_at = identity.validated_at

        collectors = [
            AwsSecurityHubConnector(factory),
            AwsGuardDutyConnector(factory),
            AwsCloudTrailConnector(factory),
            AwsConfigConnector(factory),
        ]

        permissions_status: dict[str, bool] = {}
        all_errors: list[str] = []
        services_checked: list[str] = []
        ingested = 0
        deduplicated = 0

        for region in regions:
            for collector in collectors:
                res = collector.collect(region)
                services_checked.append(f"{res.service}:{region}")
                permissions_status[res.service] = (
                    permissions_status.get(res.service, True) and res.permission_ok
                )
                all_errors.extend(res.errors)

                for raw_item in res.items:
                    await _publish_kafka_safe(
                        self.kafka_producer,
                        KAFKA_TOPIC_RAW,
                        {
                            "tenant_id": conn.tenant_id,
                            "connection_id": conn.id,
                            "service": res.service,
                            "region": region,
                            "raw": raw_item,
                        },
                        key=conn.tenant_id,
                    )
                    try:
                        norm = self.normalizer.normalize(
                            service=res.service,
                            raw=raw_item,
                            tenant_id=conn.tenant_id,
                            account_id=identity.account_id,
                            region=region,
                        )
                    except Exception as norm_exc:
                        all_errors.append(f"normalize({res.service}): {norm_exc}")
                        await _publish_kafka_safe(
                            self.kafka_producer,
                            KAFKA_TOPIC_DLQ,
                            {
                                "tenant_id": conn.tenant_id,
                                "connection_id": conn.id,
                                "service": res.service,
                                "error": str(norm_exc),
                                "raw": raw_item,
                            },
                            key=conn.tenant_id,
                        )
                        continue

                    await _publish_kafka_safe(
                        self.kafka_producer,
                        KAFKA_TOPIC_NORMALIZED,
                        {
                            "tenant_id": conn.tenant_id,
                            "fingerprint": norm.event_fingerprint,
                            "ocsf": norm.normalized_event,
                        },
                        key=conn.tenant_id,
                    )

                    existing_res = await db.execute(
                        select(CloudFinding).where(
                            CloudFinding.tenant_id == conn.tenant_id,
                            CloudFinding.event_fingerprint == norm.event_fingerprint,
                        )
                    )
                    existing = existing_res.scalar_one_or_none()
                    if existing is not None:
                        existing.last_seen_at = norm.last_seen_at or datetime.now(UTC)
                        existing.provider_updated_at = norm.provider_updated_at
                        existing.normalized_event = norm.normalized_event
                        deduplicated += 1
                    else:
                        db.add(
                            CloudFinding(
                                tenant_id=conn.tenant_id,
                                cloud_connection_id=conn.id,
                                provider=norm.provider,
                                provider_finding_id=norm.provider_finding_id,
                                provider_service=norm.provider_service,
                                account_id=norm.account_id,
                                region=norm.region,
                                resource_id=norm.resource_id,
                                finding_type=norm.finding_type,
                                severity=norm.severity,
                                title=norm.title,
                                description=norm.description,
                                first_seen_at=norm.first_seen_at,
                                last_seen_at=norm.last_seen_at,
                                provider_updated_at=norm.provider_updated_at,
                                event_fingerprint=norm.event_fingerprint,
                                source_event_reference=norm.source_event_reference,
                                normalized_event=norm.normalized_event,
                                normalization_version=norm.normalization_version,
                                mapping_status=norm.mapping_status,
                                evidence_reference=norm.evidence_reference,
                            )
                        )
                        ingested += 1
                        await _publish_kafka_safe(
                            self.kafka_producer,
                            KAFKA_TOPIC_FINDINGS,
                            {
                                "tenant_id": conn.tenant_id,
                                "provider": "aws",
                                "service": norm.provider_service,
                                "severity": norm.severity,
                                "fingerprint": norm.event_fingerprint,
                                "title": norm.title,
                            },
                            key=conn.tenant_id,
                        )

        now = datetime.now(UTC)
        conn.permissions_status = permissions_status
        conn.last_synced_at = now
        conn.status = "connected"
        conn.last_error = "; ".join(all_errors[:5]) if all_errors else None

        sync_run.status = "partial" if all_errors else "completed"
        sync_run.services_checked = services_checked
        sync_run.findings_ingested = ingested
        sync_run.findings_deduplicated = deduplicated
        sync_run.error_summary = "; ".join(all_errors[:5]) if all_errors else None
        sync_run.completed_at = now

        db.add(
            AuditEvent(
                tenant_id=conn.tenant_id,
                actor_user_id=actor_user_id,
                action="cloud.aws.sync_completed",
                resource_type="cloud_sync_run",
                resource_id=sync_run.id,
                details={
                    "status": sync_run.status,
                    "ingested": ingested,
                    "deduplicated": deduplicated,
                },
            )
        )
        await _publish_kafka_safe(
            self.kafka_producer,
            KAFKA_TOPIC_SYNC_STATUS,
            {
                "tenant_id": conn.tenant_id,
                "connection_id": conn.id,
                "sync_run_id": sync_run.id,
                "status": sync_run.status,
                "ingested": ingested,
                "deduplicated": deduplicated,
            },
            key=conn.tenant_id,
        )
        await db.commit()
        await db.refresh(sync_run)
        return sync_run
