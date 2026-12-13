"""OCSF 1.9.0 event normalization and deterministic fingerprinting for AWS findings."""
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
from typing import Any

OCSF_SCHEMA_VERSION = "1.9.0"

SEVERITY_ID_MAP = {
    "informational": 1,
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
    "fatal": 6,
}


def compute_event_fingerprint(
    tenant_id: str,
    provider: str,
    provider_service: str,
    provider_finding_id: str,
    account_id: str,
    region: str,
) -> str:
    raw = "|".join(
        [tenant_id, provider, provider_service, provider_finding_id, account_id, region]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _normalize_severity(label: str | None, numeric: float | None = None) -> tuple[str, int]:
    if label:
        low = str(label).strip().lower()
        if low in SEVERITY_ID_MAP:
            return ("info" if low == "informational" else low), SEVERITY_ID_MAP[low]
    if numeric is not None:
        if numeric >= 7.0:
            return "critical", 5
        if numeric >= 4.0:
            return "high", 4
        if numeric >= 2.0:
            return "medium", 3
        if numeric > 0:
            return "low", 2
    return "info", 1


def _iso_or_now(val: Any) -> str:
    if isinstance(val, datetime):
        return val.astimezone(UTC).isoformat()
    if isinstance(val, str) and val.strip():
        return val
    return datetime.now(UTC).isoformat()


@dataclass
class NormalizedCloudEvent:
    provider: str
    provider_service: str
    provider_finding_id: str
    account_id: str
    region: str
    resource_id: str
    finding_type: str
    severity: str
    title: str
    description: str
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    provider_updated_at: datetime | None
    event_fingerprint: str
    source_event_reference: str
    normalized_event: dict[str, Any]
    normalization_version: str
    mapping_status: str
    evidence_reference: dict[str, Any]


def _parse_dt(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=UTC)
    if isinstance(val, str) and val.strip():
        try:
            return datetime.fromisoformat(val.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


class AwsEventNormalizer:
    """Maps AWS Security Hub, GuardDuty, CloudTrail, and Config records to OCSF 1.9.0."""

    def normalize(
        self,
        service: str,
        raw: dict[str, Any],
        tenant_id: str,
        account_id: str,
        region: str,
    ) -> NormalizedCloudEvent:
        if service == "securityhub":
            return self._map_security_hub(raw, tenant_id, account_id, region)
        if service == "guardduty":
            return self._map_guardduty(raw, tenant_id, account_id, region)
        if service == "cloudtrail":
            return self._map_cloudtrail(raw, tenant_id, account_id, region)
        if service == "config":
            return self._map_config(raw, tenant_id, account_id, region)
        raise ValueError(f"Unsupported AWS service for OCSF mapping: {service}")

    def _base_ocsf(
        self,
        *,
        class_uid: int,
        class_name: str,
        category_uid: int,
        category_name: str,
        severity: str,
        severity_id: int,
        time_iso: str,
        product_name: str,
        account_id: str,
        region: str,
        finding_uid: str,
        title: str,
        desc: str,
        resources: list[dict[str, Any]],
        unmapped: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "metadata": {
                "version": OCSF_SCHEMA_VERSION,
                "product": {"vendor_name": "AWS", "name": product_name},
            },
            "class_uid": class_uid,
            "class_name": class_name,
            "category_uid": category_uid,
            "category_name": category_name,
            "activity_id": 1,
            "severity_id": severity_id,
            "severity": severity,
            "time": time_iso,
            "cloud": {"provider": "AWS", "account": {"uid": account_id}, "region": region},
            "finding_info": {"uid": finding_uid, "title": title, "desc": desc},
            "resources": resources,
            "unmapped": unmapped,
        }

    def _map_security_hub(
        self, raw: dict[str, Any], tenant_id: str, account_id: str, region: str
    ) -> NormalizedCloudEvent:
        finding_id = str(raw.get("Id") or "")
        title = str(raw.get("Title") or "")
        mapping_status = "mapped" if (finding_id and title) else "incomplete"
        finding_id = finding_id or f"unmapped-{hashlib.sha256(str(raw).encode()).hexdigest()[:12]}"
        title = title or "Unmapped Security Hub Finding"

        sev_label = (raw.get("Severity") or {}).get("Label")
        severity, severity_id = _normalize_severity(sev_label)
        resources_raw = raw.get("Resources") or []
        resource_id = str(resources_raw[0].get("Id")) if resources_raw else account_id
        acct = str(raw.get("AwsAccountId") or account_id)
        reg = str(raw.get("Region") or region)
        types = raw.get("Types") or ["Security Hub Finding"]
        created = _parse_dt(raw.get("CreatedAt"))
        updated = _parse_dt(raw.get("UpdatedAt"))

        ocsf = self._base_ocsf(
            class_uid=2002,
            class_name="Detection Finding",
            category_uid=2,
            category_name="Findings",
            severity=severity,
            severity_id=severity_id,
            time_iso=_iso_or_now(raw.get("UpdatedAt") or raw.get("CreatedAt")),
            product_name=str(raw.get("ProductName") or "AWS Security Hub"),
            account_id=acct,
            region=reg,
            finding_uid=finding_id,
            title=title,
            desc=str(raw.get("Description") or ""),
            resources=[{"uid": str(r.get("Id", "")), "type": str(r.get("Type", ""))} for r in resources_raw],
            unmapped={"workflow_status": (raw.get("Workflow") or {}).get("Status")},
        )
        return NormalizedCloudEvent(
            provider="aws",
            provider_service="securityhub",
            provider_finding_id=finding_id,
            account_id=acct,
            region=reg,
            resource_id=resource_id,
            finding_type=str(types[0]),
            severity=severity,
            title=title,
            description=str(raw.get("Description") or ""),
            first_seen_at=created,
            last_seen_at=updated or created,
            provider_updated_at=updated,
            event_fingerprint=compute_event_fingerprint(tenant_id, "aws", "securityhub", finding_id, acct, reg),
            source_event_reference=finding_id,
            normalized_event=ocsf,
            normalization_version=f"ocsf-{OCSF_SCHEMA_VERSION}",
            mapping_status=mapping_status,
            evidence_reference={"product_arn": raw.get("ProductArn"), "remediation": raw.get("Remediation")},
        )

    def _map_guardduty(
        self, raw: dict[str, Any], tenant_id: str, account_id: str, region: str
    ) -> NormalizedCloudEvent:
        finding_id = str(raw.get("Id") or "")
        ftype = str(raw.get("Type") or "")
        mapping_status = "mapped" if (finding_id and ftype) else "incomplete"
        finding_id = finding_id or f"unmapped-{hashlib.sha256(str(raw).encode()).hexdigest()[:12]}"
        ftype = ftype or "GuardDuty:Unknown"

        severity, severity_id = _normalize_severity(None, raw.get("Severity"))
        acct = str(raw.get("AccountId") or account_id)
        reg = str(raw.get("Region") or region)
        res = raw.get("Resource") or {}
        res_type = str(res.get("ResourceType") or "AWSResource")
        resource_id = str(
            (res.get("InstanceDetails") or {}).get("InstanceId")
            or (res.get("AccessKeyDetails") or {}).get("UserName")
            or acct
        )
        title = str(raw.get("Title") or ftype)
        desc = str(raw.get("Description") or "")
        created = _parse_dt(raw.get("CreatedAt"))
        updated = _parse_dt(raw.get("UpdatedAt"))

        ocsf = self._base_ocsf(
            class_uid=2002,
            class_name="Detection Finding",
            category_uid=2,
            category_name="Findings",
            severity=severity,
            severity_id=severity_id,
            time_iso=_iso_or_now(raw.get("UpdatedAt") or raw.get("CreatedAt")),
            product_name="Amazon GuardDuty",
            account_id=acct,
            region=reg,
            finding_uid=finding_id,
            title=title,
            desc=desc,
            resources=[{"uid": resource_id, "type": res_type}],
            unmapped={"arn": raw.get("Arn"), "numeric_severity": raw.get("Severity")},
        )
        return NormalizedCloudEvent(
            provider="aws",
            provider_service="guardduty",
            provider_finding_id=finding_id,
            account_id=acct,
            region=reg,
            resource_id=resource_id,
            finding_type=ftype,
            severity=severity,
            title=title,
            description=desc,
            first_seen_at=created,
            last_seen_at=updated or created,
            provider_updated_at=updated,
            event_fingerprint=compute_event_fingerprint(tenant_id, "aws", "guardduty", finding_id, acct, reg),
            source_event_reference=str(raw.get("Arn") or finding_id),
            normalized_event=ocsf,
            normalization_version=f"ocsf-{OCSF_SCHEMA_VERSION}",
            mapping_status=mapping_status,
            evidence_reference={"service": raw.get("Service")},
        )

    def _map_cloudtrail(
        self, raw: dict[str, Any], tenant_id: str, account_id: str, region: str
    ) -> NormalizedCloudEvent:
        event_id = str(raw.get("EventId") or "")
        event_name = str(raw.get("EventName") or "")
        mapping_status = "mapped" if (event_id and event_name) else "incomplete"
        event_id = event_id or f"unmapped-{hashlib.sha256(str(raw).encode()).hexdigest()[:12]}"
        event_name = event_name or "UnknownAPICall"

        resources_raw = raw.get("Resources") or []
        resource_id = str(resources_raw[0].get("ResourceName")) if resources_raw else account_id
        ev_time = _parse_dt(raw.get("EventTime"))
        event_source = str(raw.get("EventSource") or "aws.cloudtrail")
        username = str(raw.get("Username") or "unknown")
        is_auth = event_name in {"ConsoleLogin", "AssumeRole", "GetSessionToken"}
        class_uid, class_name = (3002, "Authentication") if is_auth else (6003, "API Activity")

        ocsf = self._base_ocsf(
            class_uid=class_uid,
            class_name=class_name,
            category_uid=3 if is_auth else 6,
            category_name="Identity & Access Management" if is_auth else "Application Activity",
            severity="info",
            severity_id=1,
            time_iso=_iso_or_now(raw.get("EventTime")),
            product_name="AWS CloudTrail",
            account_id=account_id,
            region=region,
            finding_uid=event_id,
            title=f"CloudTrail {event_name} by {username}",
            desc=f"{event_source}:{event_name}",
            resources=[{"uid": str(r.get("ResourceName", "")), "type": str(r.get("ResourceType", ""))} for r in resources_raw],
            unmapped={"username": username, "event_source": event_source},
        )
        return NormalizedCloudEvent(
            provider="aws",
            provider_service="cloudtrail",
            provider_finding_id=event_id,
            account_id=account_id,
            region=region,
            resource_id=resource_id,
            finding_type=f"{event_source}:{event_name}",
            severity="info",
            title=f"CloudTrail {event_name}",
            description=f"{event_source}:{event_name} initiated by {username}",
            first_seen_at=ev_time,
            last_seen_at=ev_time,
            provider_updated_at=ev_time,
            event_fingerprint=compute_event_fingerprint(tenant_id, "aws", "cloudtrail", event_id, account_id, region),
            source_event_reference=event_id,
            normalized_event=ocsf,
            normalization_version=f"ocsf-{OCSF_SCHEMA_VERSION}",
            mapping_status=mapping_status,
            evidence_reference={"event_source": event_source, "username": username},
        )

    def _map_config(
        self, raw: dict[str, Any], tenant_id: str, account_id: str, region: str
    ) -> NormalizedCloudEvent:
        rule_name = str(raw.get("ConfigRuleName") or "")
        comp_type = str(raw.get("ComplianceType") or raw.get("RuleComplianceType") or "INSUFFICIENT_DATA")
        ident = (raw.get("EvaluationResultIdentifier") or {}).get("EvaluationResultQualifier") or {}
        resource_id = str(ident.get("ResourceId") or rule_name or account_id)
        resource_type = str(ident.get("ResourceType") or "AWS::Config::Rule")
        mapping_status = "mapped" if rule_name else "incomplete"
        rule_name = rule_name or "unknown-config-rule"

        severity = "high" if comp_type == "NON_COMPLIANT" else "info"
        severity_id = 4 if comp_type == "NON_COMPLIANT" else 1
        finding_id = f"{rule_name}:{resource_id}"
        recorded_at = _parse_dt(raw.get("ResultRecordedTime"))

        ocsf = self._base_ocsf(
            class_uid=2003,
            class_name="Compliance Finding",
            category_uid=2,
            category_name="Findings",
            severity=severity,
            severity_id=severity_id,
            time_iso=_iso_or_now(raw.get("ResultRecordedTime")),
            product_name="AWS Config",
            account_id=account_id,
            region=region,
            finding_uid=finding_id,
            title=f"AWS Config {rule_name}: {comp_type}",
            desc=str(raw.get("Annotation") or f"Rule {rule_name} evaluated as {comp_type}"),
            resources=[{"uid": resource_id, "type": resource_type}],
            unmapped={"compliance_type": comp_type},
        )
        return NormalizedCloudEvent(
            provider="aws",
            provider_service="config",
            provider_finding_id=finding_id,
            account_id=account_id,
            region=region,
            resource_id=resource_id,
            finding_type=f"AWSConfig:{comp_type}",
            severity=severity,
            title=f"AWS Config {rule_name}: {comp_type}",
            description=str(raw.get("Annotation") or f"Rule {rule_name} evaluated as {comp_type}"),
            first_seen_at=recorded_at,
            last_seen_at=recorded_at,
            provider_updated_at=recorded_at,
            event_fingerprint=compute_event_fingerprint(tenant_id, "aws", "config", finding_id, account_id, region),
            source_event_reference=finding_id,
            normalized_event=ocsf,
            normalization_version=f"ocsf-{OCSF_SCHEMA_VERSION}",
            mapping_status=mapping_status,
            evidence_reference={"compliance_type": comp_type, "rule_name": rule_name},
        )
