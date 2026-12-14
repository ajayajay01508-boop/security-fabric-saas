# Cloud Zeus 2.0 — Target System Architecture

**Status:** Active Blueprint (Phase 0–2 Implemented)  
**Canonical Backend:** `apps/api-gateway` (Python 3.11 + FastAPI + SQLAlchemy 2 + Alembic + Pydantic v2)  
**Canonical Frontend:** `apps/dashboard-ui` (React 18 + TypeScript + Vite + Tailwind CSS + Recharts)  
**Canonical Intelligence Service:** `services/ai-detection-engine` (Gemini + Hugging Face BERT + scikit-learn/ONNX + Model Router)

## 1. Architectural Layers

1. **Layer 1 — User Experience (`apps/dashboard-ui`)**: Unified Security Command Center (`DashboardPage`, `AlertsPage`, `CloudPage` at `/cloud`, `TelemetryPage`, `BillingPage`, `LoginPage`, `RegisterPage`).
2. **Layer 2 — Application & Identity (`apps/api-gateway`)**: OIDC/JWT auth with `tenant_id` claims, fail-closed `require_tenant_id` enforcement across REST & WebSockets, rate limiting, OpenAPI contracts, and `/api/v1/*` domain routers (`/api/v1/tenants`, `/api/v1/audit`, `/api/v1/cloud`).
3. **Layer 3 — Multi-Cloud Connectivity (`apps/api-gateway/app/connectors/aws/`)**: Read-only AWS connectors using `boto3` (`sts:GetCallerIdentity`, `sts:AssumeRole`, Security Hub, GuardDuty, bounded CloudTrail `LookupEvents`, AWS Config). Azure (`azure-mgmt-*`) and GCP (`google-cloud-*`) remain planned for later milestones and are not yet live.
4. **Layer 4 — Telemetry Fabric**: OCSF **1.9.0** normalization (`apps/api-gateway/app/normalization/ocsf.py`), deterministic SHA-256 `event_fingerprint` deduplication, Apache Kafka (`cloud.raw.v1`, `cloud.normalized.v1`, `findings.detected.v1`, `cloud.sync.status.v1`, `cloud.dlq.v1`), and PostgreSQL persistence (`cloud_connections`, `cloud_findings`, `cloud_sync_runs`).
5. **Layer 5 — Zeus Intelligence Core (`services/ai-detection-engine`)**:
   - **Engine A (Gemini)**: `google-genai` structured incident investigation, attack-path reasoning, and evidence-grounded recommendations (Phase 3).
   - **Engine B (BERT)**: Fine-tuned Hugging Face classifier exported to ONNX for security event categorization (Phase 3).
   - **Engine C (Behavioral ML)**: `scikit-learn` Isolation Forest + time-window baselines.
   - **Engine D (Model Router)** & **Engine E (pgvector RAG)**: Policy-first routing and tenant-scoped evidence retrieval (Phase 3).
6. **Layer 6 — Security Control Plane**: OPA/Rego deterministic policy gate, time-bound human approval bound to exact action proposals, allowlisted remediation worker, post-execution verification, and immutable `audit_events`.
7. **Layer 7 — Persistence & Operations**: PostgreSQL (Alembic migrations `001_initial`, `002_tenants_audit_and_cloud`), Redis (cache & rate limits), Prometheus + Grafana + OpenTelemetry.

## 2. Non-Negotiable Governance Boundary

> **Gemini can propose an action, but only an authorized server-side workflow can execute it.**

Every automated or AI-recommended remediation follows:  
`Detect -> Investigate -> Propose (typed) -> Validate (OPA) -> Approve (human) -> Execute (allowlisted, least-privilege) -> Verify (cloud recheck) -> Record (audit_events)`.
