"""Read-only AWS security connectors (Security Hub, GuardDuty, CloudTrail, AWS Config)."""
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from botocore.exceptions import BotoCoreError, ClientError

from app.connectors.aws.session import AwsSessionFactory


@dataclass
class CollectorResult:
    service: str
    region: str
    items: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    permission_ok: bool = True


def _is_access_denied(exc: ClientError) -> bool:
    code = exc.response.get("Error", {}).get("Code", "")
    return code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


class AwsSecurityHubConnector:
    """Read-only Security Hub findings collector supporting GetFindingsV2 and GetFindings."""

    def __init__(self, session_factory: AwsSessionFactory, max_pages: int = 5):
        self.session_factory = session_factory
        self.max_pages = max_pages

    def collect(self, region: str) -> CollectorResult:
        result = CollectorResult(service="securityhub", region=region)
        try:
            client = self.session_factory.get_client("securityhub", region)
            next_token: str | None = None
            use_v2 = hasattr(client, "get_findings_v2")
            for _ in range(self.max_pages):
                kwargs: dict[str, Any] = {"MaxResults": 100}
                if next_token:
                    kwargs["NextToken"] = next_token
                try:
                    if use_v2:
                        resp = client.get_findings_v2(**kwargs)
                    else:
                        resp = client.get_findings(**kwargs)
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "")
                    if use_v2 and code in {"UnknownOperationException", "InvalidAction"}:
                        use_v2 = False
                        resp = client.get_findings(**kwargs)
                    else:
                        raise

                findings = resp.get("Findings", [])
                result.items.extend(findings)
                next_token = resp.get("NextToken")
                if not next_token:
                    break
        except ClientError as exc:
            if _is_access_denied(exc):
                result.permission_ok = False
            result.errors.append(f"securityhub({region}): {exc}")
        except BotoCoreError as exc:
            result.errors.append(f"securityhub({region}): {exc}")
        return result


class AwsGuardDutyConnector:
    """Read-only GuardDuty collector (ListDetectors -> ListFindings -> GetFindings)."""

    def __init__(self, session_factory: AwsSessionFactory, max_pages: int = 5):
        self.session_factory = session_factory
        self.max_pages = max_pages

    def collect(self, region: str) -> CollectorResult:
        result = CollectorResult(service="guardduty", region=region)
        try:
            client = self.session_factory.get_client("guardduty", region)
            detector_ids = client.list_detectors().get("DetectorIds", [])
            for detector_id in detector_ids:
                next_token: str | None = None
                for _ in range(self.max_pages):
                    list_kwargs: dict[str, Any] = {"DetectorId": detector_id, "MaxResults": 50}
                    if next_token:
                        list_kwargs["NextToken"] = next_token
                    list_resp = client.list_findings(**list_kwargs)
                    finding_ids = list_resp.get("FindingIds", [])
                    if finding_ids:
                        get_resp = client.get_findings(
                            DetectorId=detector_id, FindingIds=finding_ids
                        )
                        result.items.extend(get_resp.get("Findings", []))
                    next_token = list_resp.get("NextToken")
                    if not next_token:
                        break
        except ClientError as exc:
            if _is_access_denied(exc):
                result.permission_ok = False
            result.errors.append(f"guardduty({region}): {exc}")
        except BotoCoreError as exc:
            result.errors.append(f"guardduty({region}): {exc}")
        return result


class AwsCloudTrailConnector:
    """Bounded read-only CloudTrail LookupEvents collector (not a replacement for S3/EventBridge)."""

    def __init__(
        self,
        session_factory: AwsSessionFactory,
        lookback_hours: int = 24,
        max_pages: int = 3,
    ):
        self.session_factory = session_factory
        self.lookback_hours = lookback_hours
        self.max_pages = max_pages

    def collect(self, region: str) -> CollectorResult:
        result = CollectorResult(service="cloudtrail", region=region)
        try:
            client = self.session_factory.get_client("cloudtrail", region)
            end_time = datetime.now(UTC)
            start_time = end_time - timedelta(hours=self.lookback_hours)
            next_token: str | None = None
            for _ in range(self.max_pages):
                kwargs: dict[str, Any] = {
                    "StartTime": start_time,
                    "EndTime": end_time,
                    "MaxResults": 50,
                }
                if next_token:
                    kwargs["NextToken"] = next_token
                resp = client.lookup_events(**kwargs)
                result.items.extend(resp.get("Events", []))
                next_token = resp.get("NextToken")
                if not next_token:
                    break
        except ClientError as exc:
            if _is_access_denied(exc):
                result.permission_ok = False
            result.errors.append(f"cloudtrail({region}): {exc}")
        except BotoCoreError as exc:
            result.errors.append(f"cloudtrail({region}): {exc}")
        return result


class AwsConfigConnector:
    """Read-only AWS Config compliance collector."""

    def __init__(self, session_factory: AwsSessionFactory, max_rules: int = 25):
        self.session_factory = session_factory
        self.max_rules = max_rules

    def collect(self, region: str) -> CollectorResult:
        result = CollectorResult(service="config", region=region)
        try:
            client = self.session_factory.get_client("config", region)
            rules_resp = client.describe_config_rules()
            rules = rules_resp.get("ConfigRules", [])[: self.max_rules]
            if not rules:
                return result

            rule_names = [r["ConfigRuleName"] for r in rules if r.get("ConfigRuleName")]
            comp_resp = client.describe_compliance_by_config_rule(ConfigRuleNames=rule_names)
            for comp in comp_resp.get("ComplianceByConfigRules", []):
                rule_name = comp.get("ConfigRuleName", "unknown-rule")
                compliance_type = comp.get("Compliance", {}).get("ComplianceType", "INSUFFICIENT_DATA")
                details_resp = client.get_compliance_details_by_config_rule(
                    ConfigRuleName=rule_name,
                    ComplianceTypes=["NON_COMPLIANT", "COMPLIANT", "INSUFFICIENT_DATA"],
                    Limit=25,
                )
                evals = details_resp.get("EvaluationResults", [])
                if evals:
                    for ev in evals:
                        result.items.append(
                            {
                                "ConfigRuleName": rule_name,
                                "RuleComplianceType": compliance_type,
                                **ev,
                            }
                        )
                else:
                    result.items.append(
                        {
                            "ConfigRuleName": rule_name,
                            "RuleComplianceType": compliance_type,
                            "ComplianceType": compliance_type,
                        }
                    )
        except ClientError as exc:
            if _is_access_denied(exc):
                result.permission_ok = False
            result.errors.append(f"config({region}): {exc}")
        except BotoCoreError as exc:
            result.errors.append(f"config({region}): {exc}")
        return result
