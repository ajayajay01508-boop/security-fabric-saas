# Cloud Zeus 2.0 — AI-Native Multi-Cloud Security Intelligence Platform

**Canonical Backend:** `apps/api-gateway` (FastAPI + SQLAlchemy 2 + Alembic + PostgreSQL + Kafka + Redis)  
**Canonical Frontend:** `apps/dashboard-ui` (React 18 + TypeScript + Vite + Tailwind CSS)  
**Canonical AI Engine:** `services/ai-detection-engine`

## Implemented Capabilities (Phase 0 – Phase 2)

- **Multi-Tenant Security & Audit (`Phase 1.5`):** Tenant-scoped JWT claims, fail-closed `require_tenant_id` enforcement across REST & WebSocket endpoints, immutable `audit_events`, and Alembic migrations (`001_initial`, `002_tenants_audit_and_cloud`).
- **Read-Only AWS Connector (`Phase 2`):** STS `AssumeRole` / `GetCallerIdentity` validation and read-only collection from **AWS Security Hub**, **Amazon GuardDuty**, **AWS CloudTrail** (bounded `LookupEvents`), and **AWS Config**.
- **OCSF 1.9.0 Normalization & Idempotency (`Phase 2`):** Normalizes AWS findings into OCSF `1.9.0` (`2002`, `2003`, `3002`, `6003`), deduplicates via deterministic `(tenant_id, event_fingerprint)`, and publishes to Kafka (`cloud.raw.v1`, `cloud.normalized.v1`, `findings.detected.v1`, `cloud.sync.status.v1`, `cloud.dlq.v1`).
- **Command Center UI:** `/dashboard`, `/alerts`, `/cloud` (AWS connections, sync history, OCSF 1.9.0 findings explorer), `/telemetry`, and `/billing`.
- **Azure & GCP:** Architecture scaffolding and baseline posture descriptors exist; live Azure/GCP SDK connectors are planned for a future phase.

## Architecture & Runbooks
- [Target Architecture](docs/architecture/CLOUD_ZEUS_2_ARCHITECTURE.md)
- [OCSF 1.9.0 Event Mapping](docs/architecture/OCSF_EVENT_MAPPING.md)
- [AWS Read-Only IAM Policy](docs/security/AWS_READ_ONLY_IAM_POLICY.md)
- [AWS Connector Setup](docs/runbooks/AWS_CONNECTOR_SETUP.md) & [Troubleshooting](docs/runbooks/AWS_CONNECTOR_TROUBLESHOOTING.md)

## Local Development

```bash
# Backend API Gateway
cd apps/api-gateway
uvicorn app.main:app --reload --port 8000

# Frontend Dashboard UI
cd apps/dashboard-ui
npm ci && npm run dev
```

*Note: Legacy `ml/benchmark_100k.py` figures (86.50% synthetic / 100% on a 12+ example corpus) reflect offline prototype scripts, not verified production detection accuracy.*
