# OCSF 1.9.0 Event Mapping Specification

Cloud Zeus 2.0 pins `OCSF_SCHEMA_VERSION = "1.9.0"` (`normalization_version = "ocsf-1.9.0"`) in `apps/api-gateway/app/normalization/ocsf.py`.

## Service-to-OCSF Class Mapping

| AWS Service | AWS API(s) | OCSF Class UID | OCSF Class Name | Category UID / Name |
| --- | --- | --- | --- | --- |
| Security Hub | `GetFindingsV2` / `GetFindings` | `2002` | Detection Finding | `2` / Findings |
| GuardDuty | `ListDetectors`, `ListFindings`, `GetFindings` | `2002` | Detection Finding | `2` / Findings |
| CloudTrail (Auth) | `LookupEvents` (`ConsoleLogin`, `AssumeRole`, `GetSessionToken`) | `3002` | Authentication | `3` / Identity & Access Management |
| CloudTrail (API) | `LookupEvents` (other events) | `6003` | API Activity | `6` / Application Activity |
| AWS Config | `DescribeConfigRules`, `DescribeComplianceByConfigRule`, `GetComplianceDetailsByConfigRule` | `2003` | Compliance Finding | `2` / Findings |

## Deterministic Fingerprinting & Idempotency
- `event_fingerprint` is computed as `sha256(f"{tenant_id}|{provider}|{provider_service}|{provider_finding_id}|{account_id}|{region}")`.
- `cloud_findings` enforces `UniqueConstraint("tenant_id", "event_fingerprint", name="uq_cloud_findings_tenant_fingerprint")`.
- Re-syncing the same AWS finding updates `last_seen_at`, `provider_updated_at`, and `normalized_event`, increments `findings_deduplicated`, and creates zero duplicate rows.

## Kafka Topics
- `cloud.raw.v1`: Raw AWS event envelope per item.
- `cloud.normalized.v1`: Normalized OCSF `1.9.0` payload.
- `findings.detected.v1`: Emitted for newly ingested findings.
- `cloud.sync.status.v1`: Sync lifecycle status (`completed`, `partial`, `failed`).
- `cloud.dlq.v1`: Raw payloads that fail normalization.
