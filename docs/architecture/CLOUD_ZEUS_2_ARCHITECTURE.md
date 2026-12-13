# Cloud Zeus 2.0 — Target System Architecture

**Status:** Active Blueprint (Phase 0–1 Foundation)  
**Canonical Backend:** `apps/api-gateway` (Python 3.11 + FastAPI + SQLAlchemy 2 + Alembic + Pydantic v2)  
**Canonical Frontend:** `apps/dashboard-ui` (React 18 + TypeScript + Vite + Tailwind CSS + Recharts)  
**Canonical Intelligence Service:** `services/ai-detection-engine` (Gemini + Hugging Face BERT + scikit-learn/ONNX + Model Router)

## 1. Architectural Layers

1. **Layer 1 — User Experience (`apps/dashboard-ui`)**: Unified Security Command Center (Overview, Cloud Connections, Asset Inventory, Threat Center, Incident Command, Zeus AI Analyst, Attack Paths, Response Center, Compliance, Model Lab, Audit Center, Administration).
2. **Layer 2 — Application & Identity (`apps/api-gateway`)**: OIDC/JWT auth, RBAC, tenant resolution, rate limiting, OpenAPI contracts, and `/api/v1/*` domain routers.
3. **Layer 3 — Multi-Cloud Connectivity (`services/cloud-connector-worker`)**: Read-only cross-account / workload-identity connectors for AWS (`boto3`: Security Hub, GuardDuty, CloudTrail, Config, S3), Azure (`azure-mgmt-*`: Defender for Cloud, Resource Graph, Event Hubs), and GCP (`google-cloud-*`: Security Command Center, Audit Logs, Asset Inventory).
4. **Layer 4 — Telemetry Fabric**: OCSF-compatible normalization, Pydantic schema validation, Apache Kafka (`cloud.raw.v1`, `cloud.normalized.v1`, `findings.detected.v1`, `incidents.created.v1`, `actions.requested.v1`, `actions.executed.v1`), transactional outbox, and S3 raw evidence retention.
5. **Layer 5 — Zeus Intelligence Core (`services/ai-detection-engine`)**:
   - **Engine A (Gemini)**: `google-genai` structured incident investigation, attack-path reasoning, and evidence-grounded recommendations.
   - **Engine B (BERT)**: Fine-tuned Hugging Face classifier exported to ONNX for security event categorization.
   - **Engine C (Behavioral ML)**: `scikit-learn` Isolation Forest + time-window baselines.
   - **Engine D (Model Router)** & **Engine E (pgvector RAG)**: Policy-first routing and tenant-scoped evidence retrieval.
6. **Layer 6 — Security Control Plane**: OPA/Rego deterministic policy gate, time-bound human approval bound to exact action proposals, allowlisted remediation worker, post-execution verification, and immutable audit events.
7. **Layer 7 — Persistence & Operations**: PostgreSQL (with `tenant_id` isolation / RLS), Redis (cache & rate limits), Prometheus + Grafana + OpenTelemetry.

## 2. Non-Negotiable Governance Boundary

> **Gemini can propose an action, but only an authorized server-side workflow can execute it.**

Every automated or AI-recommended remediation follows:  
`Detect -> Investigate -> Propose (typed) -> Validate (OPA) -> Approve (human) -> Execute (allowlisted, least-privilege) -> Verify (cloud recheck) -> Record (audit_events)`.
