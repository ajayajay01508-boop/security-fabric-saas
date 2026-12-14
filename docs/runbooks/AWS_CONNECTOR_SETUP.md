# AWS Connector Setup Runbook

## Prerequisites
- Read-only IAM role created per `docs/security/AWS_READ_ONLY_IAM_POLICY.md`.
- API Gateway running with Alembic head (`002_tenants_audit_and_cloud`) applied.
- Authenticated tenant user JWT (`POST /auth/token`).

## Step 1: Create Connection
Use the **Cloud AWS** page (`/cloud`) in `apps/dashboard-ui` or call:

```bash
curl -X POST http://localhost:8000/api/v1/cloud/aws/connections \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Prod AWS Security ReadOnly",
    "role_arn": "arn:aws:iam::123456789012:role/CloudZeusReadOnly",
    "external_id": "<TENANT_EXTERNAL_ID>",
    "regions": ["ap-south-1"]
  }'
```

## Step 2: Validate Identity (STS GetCallerIdentity)
```bash
curl -X POST http://localhost:8000/api/v1/cloud/aws/connections/<CONNECTION_ID>/validate \
  -H "Authorization: Bearer <TOKEN>"
```
Expected: `status: "connected"`, `account_id` and `caller_arn` populated, `audit_events` row `cloud.aws.connection_validated` recorded.

## Step 3: Trigger Read-Only Sync
```bash
curl -X POST http://localhost:8000/api/v1/cloud/aws/connections/<CONNECTION_ID>/sync \
  -H "Authorization: Bearer <TOKEN>"
```
The coordinator runs Security Hub, GuardDuty, CloudTrail (bounded 24h lookback), and AWS Config across configured regions, normalizes findings to **OCSF 1.9.0**, publishes to Kafka topics (`cloud.raw.v1`, `cloud.normalized.v1`, `findings.detected.v1`, `cloud.sync.status.v1`, and `cloud.dlq.v1` on normalization failure), and persists idempotent `cloud_findings` rows keyed by `(tenant_id, event_fingerprint)`.
