# AWS Connector Troubleshooting Runbook

## 1. `AWS credentials not configured in runtime environment`
- **Cause:** `AwsCredentialProvider` has no runtime credentials (IAM instance/task role or env vars) and no `AssumeRole` credentials.
- **Fix:** Attach an IAM task/instance role to the API Gateway runtime or configure `role_arn` + `external_id` with a caller role allowed to call `sts:AssumeRole`.

## 2. `AccessDenied` / `AccessDeniedException` on a Specific Service
- **Symptom:** `sync_run.status` is `partial` and `permissions_status.<service>` is `false`.
- **Cause:** The target IAM role is missing read-only permissions for one service (e.g., `guardduty:ListDetectors` or `securityhub:GetFindingsV2`).
- **Fix:** Update the role policy using `docs/security/AWS_READ_ONLY_IAM_POLICY.md` and re-run `POST /api/v1/cloud/aws/connections/{id}/sync`. Other permitted services still ingest normally.

## 3. `ThrottlingException` in CloudTrail `LookupEvents`
- **Symptom:** `error_summary` includes `cloudtrail(<region>): ... ThrottlingException`.
- **Cause:** CloudTrail `LookupEvents` is rate-limited per account/region (default 2 req/s).
- **Note:** `AwsCloudTrailConnector` is intentionally bounded (`lookback_hours=24`, `max_pages=3`). For high-volume CloudTrail ingestion, configure an S3/EventBridge trail pipeline in a future milestone.

## 4. `mapping_status == "incomplete"` in `cloud_findings`
- **Cause:** Upstream AWS payload omitted expected fields (e.g., `Title` or `Id`).
- **Behavior:** The OCSF 1.9.0 normalizer preserves the raw reference and marks `mapping_status = "incomplete"` instead of dropping the finding. If normalization raises an unhandled exception, the raw payload is routed to `cloud.dlq.v1`.
