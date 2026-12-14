# Cloud Zeus 2.0 — Repository Audit (Phase 0)

**Date:** 2026-12-13  
**Branch:** `feat/cloud-zeus-2-foundation`  
**Base Commit:** `3160fed` (`Connect Cloud Zeus UI and README to live Render Control Plane API`)

## 1. Executive Summary

`security-fabric-saas` is a working multi-service prototype with a solid FastAPI backend (`apps/api-gateway`), a React/TypeScript/Vite frontend (`apps/dashboard-ui`), a scikit-learn/ONNX detection worker (`services/ai-detection-engine`), notification and voice alert workers, and Kubernetes/Terraform/Docker Compose scaffolding. However, it currently has **duplicate application entry points**, **missing multi-tenant database isolation**, **unwired frontend routing**, **simulated cloud posture/remediation endpoints**, and **a stale pickled ML model**.

## 2. Baseline Verification Results (Executed 2026-12-13)

| Suite / Check | Command | Result | Notes |
| --- | --- | --- | --- |
| API Gateway | `pytest apps/api-gateway/tests` | **126 passed** | SQLite in-memory; 6 deprecation warnings (Pydantic v1 `class Config`, `passlib` `crypt`) |
| AI Detection Engine | `pytest services/ai-detection-engine/tests` | **21 passed** | `models/detector.pkl` (sklearn 1.4.2) fails to unpickle under sklearn 1.9.1; falls back to heuristics |
| Notification Worker | `pytest services/notification-worker/tests` | **11 passed** | Clean |
| Voice Alert Service | `pytest services/voice-alert-service/tests` | **17 passed** | Clean |
| Shared Python Utils | `pytest shared/python-utils/tests` | **20 passed** | Clean |
| Load-Test Quality | `pytest tests/quality` | **21 passed** | Clean |
| Standalone Autoplane | `pytest tests/test_autoplane.py` | **3 passed** | Tests `backend/autoplane_server.py` (in-memory mock + optional AWS `boto3` S3 probe) |
| Python Lint | `ruff check --select E9,F63,F7,F82` | **Passed** | Zero syntax/undefined-name errors |
| Dashboard UI Typecheck | `cd apps/dashboard-ui && npm run typecheck` | **Passed** | `tsc --noEmit` clean |
| Dashboard UI Build | `cd apps/dashboard-ui && npm run build` | **Passed** | `vite build` succeeded (35 modules, `dist/assets/index-*.js` 149.66 kB) |

**Total Baseline Tests:** `219 passed` across 7 Python suites.

## 3. Canonical vs. Duplicate Entry Points

| Layer | Canonical Path | Duplicate / Legacy Paths | Audit Action |
| --- | --- | --- | --- |
| Backend API | `apps/api-gateway/app/main.py` (11 routers) | `backend/autoplane_server.py`, `api/*.js` (Vercel serverless) | Migrate useful cloud posture/probe routes into `apps/api-gateway`; retire `backend/autoplane_server.py` after parity tests pass |
| Frontend UI | `apps/dashboard-ui/` | Root `index.html`, `public/index.html` (standalone GitHub Pages demo) | Wire `apps/dashboard-ui/src/App.tsx` to all existing pages (`DashboardPage`, `AlertsPage`, `TelemetryPage`, `BillingPage`, `LoginPage`, `RegisterPage`) |
| AI Engine | `services/ai-detection-engine/` | `ml/benchmark_100k.py` | Evolve `services/ai-detection-engine` into Zeus Intelligence Core (Gemini + BERT + scikit-learn/ONNX + Model Router) |

## 4. Critical Gaps & Security Findings

1. **Simulated Cloud Posture & In-Memory Remediation (`backend/autoplane_server.py`)**:
   - `CLOUD_POSTURE` and `POLICIES` are static Python dicts; `/api/cloud/remediate` mutates in-memory dicts and appends to `REMEDIATION_LOG` rather than executing real cloud operations.
   - `verify_auth()` disables authentication if `CLOUDGUARD_CONTROL_PLANE_KEY` is unset (`if API_KEY and ...`), and `ALLOWED_ORIGINS` defaults to `*`.
   - Only `/api/cloud/aws/live-check` has real `boto3` S3 `list_buckets()` inspection; Azure and GCP have no live SDK connectors.
2. **Missing Multi-Tenant Isolation (`apps/api-gateway`)**:
   - `User` has a free-text `organization` column and `Integer` primary key; there is no `tenants` table, no `tenant_id` on `Alert` or `Subscription`, and no tenant filtering in `alerts.py` or `incidents.py`.
   - No durable `audit_events` table for tracking user, policy, and remediation actions.
3. **Unwired Frontend Router (`apps/dashboard-ui/src/App.tsx`)**:
   - `App.tsx` renders only `<LandingPage />`. Complete pages (`DashboardPage`, `AlertsPage`, `TelemetryPage`, `BillingPage`, `LoginPage`, `RegisterPage`), `Layout`, `useAuth`, and `lib/api.ts` exist but are unreachable.
4. **Stale ML Artifact (`services/ai-detection-engine/models/detector.pkl`)**:
   - Pickled under `scikit-learn==1.4.2`; fails to unpickle under `1.9.1` (`__pyx_unpickle_CyHalfBinomialLoss`), silently falling back to rule heuristics. Needs retraining/export to ONNX.
5. **Benchmark Claims (`README.md`, `ml/benchmark_100k.py`)**:
   - Reported `86.50%` (100k synthetic samples) and `100%` (12-sample corpus) must be labeled as synthetic/small-corpus baselines, not production detection accuracy.
6. **Development Secrets (`docker-compose.yaml`, `apps/api-gateway/app/core/config.py`)**:
   - `docker-compose.yaml` contains `fabric_secret` for local Postgres; `config.py` defaults `JWT_SECRET_KEY` to `"change-this-secret-key"` (mitigated in production by `startup.py` check, but must never be used outside local dev).

## 5. Phase 1.5 & Phase 2 Resolution Status (2026-12-13)

- **Resolved — Multi-Tenant Isolation (`apps/api-gateway`):** Enforced fail-closed `require_tenant_id()` across `alerts`, `incidents`, `analytics`, `telemetry`, `cloud`, and `websocket` (`/ws/threats`). Added Alembic migration `002_tenants_audit_and_cloud` with `legacy-default` tenant backfill (`00000000-0000-0000-0000-000000000001`).
- **Resolved — Real Read-Only AWS Connector & OCSF 1.9.0:** Implemented `AwsCredentialProvider` (STS `AssumeRole` + `GetCallerIdentity`), read-only collectors for Security Hub, GuardDuty, CloudTrail, and AWS Config, OCSF `1.9.0` normalization, Kafka topic emission + DLQ fallback, and `/cloud` React UI.
- **Remaining Legacy Items:** `backend/autoplane_server.py` and `services/ai-detection-engine/models/detector.pkl` (sklearn 1.4.2 mismatch) remain tracked for retirement/replacement in Phase 3.
