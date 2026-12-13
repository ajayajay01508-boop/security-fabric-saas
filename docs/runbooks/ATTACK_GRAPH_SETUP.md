# Attack Graph Setup & Operations Runbook

## Prerequisites
- PostgreSQL 15+ with Alembic migration `004_zeus_attack_graph` applied:
  ```bash
  cd apps/api-gateway
  DATABASE_URL="postgresql+asyncpg://fabric:fabric_secret@127.0.0.1:5432/security_fabric_val" ../../.venv/bin/alembic upgrade head
  ```
- Python dependencies: `networkx`, `boto3`, `stix2`.
- Dashboard UI dependencies: `@xyflow/react`, `@tanstack/react-query`.

## Ingestion Modes
1. **Read-Only AWS Connection (`mode="aws_connection"`)**: Uses STS `AssumeRole` + `ExternalId` via `CloudConnection`. Requires read-only IAM, EC2/ELBv2, S3/RDS/KMS/SecretsManager metadata, and `access-analyzer:ListAnalyzers`/`ListFindingsV2` permissions. Never reads S3 objects or Secrets values, and never creates paid Access Analyzers.
2. **Synthetic Fixture (`mode="synthetic_fixture"`)**: Clearly labelled `source_mode="synthetic_fixture"` for offline/CI validation when `AWS_ACCESS_KEY_ID` is unset.

## API Endpoints
- `POST /api/v1/attack-graph/ingest` (admin/superuser)
- `GET /api/v1/attack-graph/overview`, `/snapshots`, `/nodes`, `/edges`, `/identities`, `/critical-assets`, `/mitre/techniques`
- `GET /api/v1/attack-paths`, `/api/v1/attack-paths/{path_id}`
- `POST /api/v1/attack-paths/{path_id}/explain` (admin/superuser)
