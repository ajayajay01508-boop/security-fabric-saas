"""Canonical multi-cloud connection, synchronization, and findings API routes."""
from datetime import UTC, datetime
import os
from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.aws.coordinator import AwsSyncCoordinator
from app.core.security import get_current_active_user, require_tenant_id
from app.database import get_db
from app.models.audit import AuditEvent
from app.models.cloud import CloudConnection, CloudFinding, CloudSyncRun
from app.models.user import User
from app.services.kafka_service import kafka_producer

router = APIRouter()

BASELINE_PROVIDERS = {
    "aws": {
        "name": "Amazon Web Services",
        "region": os.getenv("AWS_REGION", "ap-south-1"),
        "connected": False,
        "services": ["Security Hub", "GuardDuty", "CloudTrail", "AWS Config", "S3"],
    },
    "azure": {
        "name": "Microsoft Azure",
        "region": os.getenv("AZURE_REGION", "centralindia"),
        "connected": False,
        "services": ["Defender for Cloud", "Resource Graph", "Event Hubs"],
    },
    "gcp": {
        "name": "Google Cloud Platform",
        "region": os.getenv("GCP_REGION", "asia-south1"),
        "connected": False,
        "services": ["Security Command Center", "Cloud Audit Logs", "Asset Inventory"],
    },
}


class AwsConnectionCreate(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    role_arn: str | None = Field(default=None, max_length=256)
    external_id: str | None = Field(default=None, max_length=128)
    regions: list[str] = Field(default_factory=lambda: ["ap-south-1"], min_length=1, max_length=10)


class CloudConnectionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    provider: str
    name: str
    account_id: str | None = None
    role_arn: str | None = None
    regions: list[str]
    status: str
    caller_arn: str | None = None
    permissions_status: dict[str, bool] | None = None
    last_validated_at: datetime | None = None
    last_synced_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime | None = None


class CloudSyncRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    cloud_connection_id: str
    status: str
    services_checked: list[str]
    findings_ingested: int
    findings_deduplicated: int
    error_summary: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None


class CloudFindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    tenant_id: str
    cloud_connection_id: str
    provider: str
    provider_finding_id: str
    provider_service: str
    account_id: str
    region: str
    resource_id: str
    finding_type: str
    severity: str
    title: str
    description: str | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    event_fingerprint: str
    source_event_reference: str
    normalized_event: dict[str, Any]
    normalization_version: str
    mapping_status: str
    evidence_reference: dict[str, Any] | None = None
    investigation_status: str
    created_at: datetime | None = None


def get_sync_coordinator() -> AwsSyncCoordinator:
    return AwsSyncCoordinator(kafka_producer=kafka_producer)


@router.get("/posture")
async def get_cloud_posture(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Return multi-cloud posture, reflecting connected AWS accounts or simulated baseline."""
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudConnection).where(
            CloudConnection.tenant_id == tenant_id,
            CloudConnection.provider == "aws",
        )
    )
    aws_conns = res.scalars().all()
    aws_connected = any(c.status == "connected" for c in aws_conns)
    providers = {k: dict(v) for k, v in BASELINE_PROVIDERS.items()}
    if aws_connected:
        providers["aws"]["connected"] = True
    return {
        "mode": "live-connected" if aws_connected else "simulated-baseline",
        "tenant_id": tenant_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "providers": providers,
    }


@router.get("/aws/live-check")
async def aws_live_readonly_check(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Run a read-only AWS S3 probe when credentials exist, otherwise return simulated fallback."""
    tenant_id = require_tenant_id(current_user)
    if not (os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY")):
        result_payload = {
            "mode": "simulated-fallback",
            "message": "Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for live read-only boto3 S3 inspection.",
            "s3_public_access_block": "unverified-no-credentials",
        }
    else:
        try:
            import boto3  # type: ignore

            s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION", "ap-south-1"))
            buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])[:5]]
            result_payload = {
                "mode": "live-boto3-readonly",
                "inspected_buckets": buckets,
                "count": len(buckets),
            }
        except Exception as exc:
            result_payload = {"mode": "boto3-error-fallback", "detail": str(exc)}

    db.add(
        AuditEvent(
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="cloud.aws.live_check",
            resource_type="cloud_connector",
            resource_id="aws",
            details={"mode": result_payload["mode"]},
        )
    )
    await db.commit()
    return result_payload


@router.post("/aws/connections", response_model=CloudConnectionResponse, status_code=status.HTTP_201_CREATED)
async def create_aws_connection(
    body: AwsConnectionCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    conn = CloudConnection(
        tenant_id=tenant_id,
        provider="aws",
        name=body.name,
        role_arn=body.role_arn,
        external_id=body.external_id,
        regions=body.regions,
        status="pending_validation",
    )
    db.add(conn)
    await db.flush()
    db.add(
        AuditEvent(
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="cloud.aws.connection_created",
            resource_type="cloud_connection",
            resource_id=conn.id,
            details={"name": conn.name, "regions": conn.regions},
        )
    )
    await db.commit()
    await db.refresh(conn)
    return conn


@router.get("/aws/connections", response_model=list[CloudConnectionResponse])
async def list_aws_connections(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudConnection)
        .where(CloudConnection.tenant_id == tenant_id, CloudConnection.provider == "aws")
        .order_by(desc(CloudConnection.created_at))
    )
    return res.scalars().all()


@router.post("/aws/connections/{connection_id}/validate", response_model=CloudConnectionResponse)
async def validate_aws_connection(
    connection_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    coordinator: AwsSyncCoordinator = Depends(get_sync_coordinator),
):
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudConnection).where(
            CloudConnection.id == connection_id,
            CloudConnection.tenant_id == tenant_id,
        )
    )
    conn = res.scalar_one_or_none()
    if not conn:
        raise HTTPException(status_code=404, detail="Cloud connection not found")
    return await coordinator.validate_connection(db, conn, actor_user_id=current_user.id)


@router.post("/aws/connections/{connection_id}/sync", response_model=CloudSyncRunResponse)
async def sync_aws_connection(
    connection_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
    coordinator: AwsSyncCoordinator = Depends(get_sync_coordinator),
):
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudConnection).where(
            CloudConnection.id == connection_id,
            CloudConnection.tenant_id == tenant_id,
        )
    )
    conn = res.scalar_one_or_none()
    if not conn:
        raise HTTPException(status_code=404, detail="Cloud connection not found")
    return await coordinator.sync_connection(db, conn, actor_user_id=current_user.id)


@router.get("/aws/connections/{connection_id}/sync-runs", response_model=list[CloudSyncRunResponse])
async def list_aws_sync_runs(
    connection_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudSyncRun)
        .where(
            CloudSyncRun.cloud_connection_id == connection_id,
            CloudSyncRun.tenant_id == tenant_id,
        )
        .order_by(desc(CloudSyncRun.started_at))
        .limit(25)
    )
    return res.scalars().all()


@router.get("/findings", response_model=list[CloudFindingResponse])
async def list_cloud_findings(
    severity: str | None = None,
    provider_service: Literal["securityhub", "guardduty", "cloudtrail", "config"] | None = None,
    region: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    query = (
        select(CloudFinding)
        .where(CloudFinding.tenant_id == tenant_id)
        .order_by(desc(CloudFinding.created_at))
        .limit(limit)
    )
    if severity:
        query = query.where(CloudFinding.severity == severity.lower())
    if provider_service:
        query = query.where(CloudFinding.provider_service == provider_service)
    if region:
        query = query.where(CloudFinding.region == region)
    res = await db.execute(query)
    return res.scalars().all()


@router.get("/findings/{finding_id}", response_model=CloudFindingResponse)
async def get_cloud_finding(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    tenant_id = require_tenant_id(current_user)
    res = await db.execute(
        select(CloudFinding).where(
            CloudFinding.id == finding_id,
            CloudFinding.tenant_id == tenant_id,
        )
    )
    finding = res.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Cloud finding not found")
    return finding
