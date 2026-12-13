"""Canonical multi-cloud posture and read-only connector probe routes.

Migrated from standalone backend/autoplane_server.py with fail-closed JWT auth,
tenant-scoped audit logging, and honest simulated-vs-live mode reporting.
"""
import os
from datetime import UTC, datetime
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_active_user
from app.database import get_db
from app.models.audit import AuditEvent
from app.models.user import User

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


@router.get("/posture")
async def get_cloud_posture(
    current_user: User = Depends(get_current_active_user),
):
    """Return multi-cloud posture baseline, clearly marked as simulated when unconfigured."""
    return {
        "mode": "simulated-baseline",
        "tenant_id": current_user.tenant_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "providers": BASELINE_PROVIDERS,
    }


@router.get("/aws/live-check")
async def aws_live_readonly_check(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """Run a read-only AWS S3 probe when credentials exist, otherwise return simulated fallback."""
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

    if current_user.tenant_id:
        db.add(
            AuditEvent(
                tenant_id=current_user.tenant_id,
                actor_user_id=current_user.id,
                action="cloud.aws.live_check",
                resource_type="cloud_connector",
                resource_id="aws",
                details={"mode": result_payload["mode"]},
            )
        )
        await db.commit()

    return result_payload
