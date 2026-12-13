"""Deterministic event correlation engine and evidence graph builder."""
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cloud import CloudFinding


@dataclass
class EvidenceLink:
    source_finding_id: str
    target_finding_id: str
    relationship: str
    reason: str


@dataclass
class CorrelationGroup:
    correlation_id: str
    tenant_id: str
    primary_finding_id: str
    related_finding_ids: list[str]
    reasons: list[str] = field(default_factory=list)
    evidence_links: list[EvidenceLink] = field(default_factory=list)


class EventCorrelationEngine:
    """Correlates findings deterministically by tenant, account, resource, provider, and time window."""

    def __init__(self, time_window_hours: int = 24):
        self.time_window_hours = time_window_hours

    async def correlate_finding(
        self,
        db: AsyncSession,
        finding: CloudFinding,
    ) -> CorrelationGroup:
        anchor_time = finding.last_seen_at or finding.created_at or datetime.now(UTC)
        if anchor_time.tzinfo is None:
            anchor_time = anchor_time.replace(tzinfo=UTC)
        window_start = anchor_time - timedelta(hours=self.time_window_hours)

        res = await db.execute(
            select(CloudFinding).where(
                CloudFinding.tenant_id == finding.tenant_id,
                CloudFinding.account_id == finding.account_id,
                CloudFinding.id != finding.id,
            )
        )
        candidates = res.scalars().all()

        related_ids: list[str] = []
        reasons: list[str] = []
        links: list[EvidenceLink] = []

        for cand in candidates:
            cand_time = cand.last_seen_at or cand.created_at or anchor_time
            if cand_time.tzinfo is None:
                cand_time = cand_time.replace(tzinfo=UTC)
            if cand_time < window_start:
                continue

            matched_on: list[str] = []
            if cand.resource_id == finding.resource_id and finding.resource_id:
                matched_on.append("same_resource")
            if cand.finding_type == finding.finding_type and cand.provider == finding.provider:
                matched_on.append("same_finding_type_and_provider")

            if matched_on:
                related_ids.append(cand.id)
                reason_str = "+".join(matched_on)
                reasons.append(f"{cand.id}:{reason_str}")
                links.append(
                    EvidenceLink(
                        source_finding_id=finding.id,
                        target_finding_id=cand.id,
                        relationship="CORRELATED_WITH",
                        reason=reason_str,
                    )
                )

        # Deterministic correlation ID anchored to tenant + sorted finding IDs
        all_ids = sorted([finding.id, *related_ids])
        corr_raw = f"{finding.tenant_id}|{'|'.join(all_ids)}"
        corr_id = hashlib.sha256(corr_raw.encode("utf-8")).hexdigest()[:32]

        return CorrelationGroup(
            correlation_id=corr_id,
            tenant_id=finding.tenant_id,
            primary_finding_id=finding.id,
            related_finding_ids=related_ids,
            reasons=reasons,
            evidence_links=links,
        )
