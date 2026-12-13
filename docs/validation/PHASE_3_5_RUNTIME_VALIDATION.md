# Phase 3.5 — Production Runtime Validation Report

**Branch:** `feat/cloud-zeus-3-runtime-validation`  
**Base Commit:** `db23faf` (`feat/cloud-zeus-3-intelligence`)  
**Validation Date:** 2026-12-13  

---

## 1. Real Infrastructure Started & Verified

| Service | Version / Artifact | Endpoint / Mode | Verification Status |
| :--- | :--- | :--- | :--- |
| **PostgreSQL** | `PostgreSQL 15.20 (Debian 15.20-0+deb12u1)` | `127.0.0.1:5432`, DB `security_fabric_val` | **Live Verified** |
| **pgvector** | `v0.8.0` (compiled from source, `vector.so`) | `CREATE EXTENSION vector` + `HNSW` (`vector_cosine_ops`) | **Live Verified** |
| **Redis** | `Redis 7.0.15` | `127.0.0.1:6379` (`PING` -> `PONG`, `SET`/`GET`) | **Live Verified** |
| **Apache Kafka** | `Apache Kafka 3.9.0` (KRaft standalone) | `localhost:9092` (7 topics created & exercised) | **Live Verified** |
| **BERT (PyTorch & ONNX)** | `prajjwal1/bert-tiny` fixture + `opset 14` ONNX (`onnxruntime 1.32.0`) | CPU inference (`torch 2.15.0+cpu`) | **Live Local Artifact Verified** |
| **Gemini (`gemini-4-hydrogen`)** | `google-genai 3.9.0` Interactions API | `GEMINI_API_KEY` unset in sandbox | **Contract Verified / Live API Unverified** |
| **AWS Connector** | Synthetic OCSF `1.9.0` AWS Security Hub fixture | `AWS_ACCESS_KEY_ID` unset in sandbox | **Synthetic Fixture / Live AWS Unverified** |

---

## 2. Database Migrations & Real PostgreSQL Findings

- **Alembic Chain Tested:**
  - `001_initial` -> `002_tenants_audit_and_cloud` -> `003_zeus_intelligence_core` (`alembic upgrade head` succeeded).
  - Downgrade `003_zeus_intelligence_core` -> `002_tenants_audit_and_cloud` and re-upgrade `003_zeus_intelligence_core` succeeded cleanly.
- **Docker Compose Hardening (`docker-compose.yaml`):**
  - Replaced `postgres:16-alpine` (lacked `pgvector`) with `pgvector/pgvector:pg16`.
  - Added Phase 3 Kafka topics (`findings.analysis.requested.v1`, `findings.classified.v1`, `findings.anomaly.detected.v1`, `incidents.investigation.requested.v1`, `incidents.investigation.completed.v1`, `intelligence.failed.v1`, `intelligence.dlq.v1`) to `kafka-init`.

---

## 3. Production Bugs Discovered & Fixed During Real Runtime Testing

1. **Post-Commit `db.refresh()` RLS Violation (`rag.py`, `orchestrator.py`):**
   - Under real PostgreSQL `FORCE ROW LEVEL SECURITY` with a non-owner role (`zeus_app_user`, `NOBYPASSRLS`), `await db.commit()` clears transaction-local `set_config('app.current_tenant_id', ..., true)`, causing subsequent `await db.refresh(...)` calls to fail with `InvalidRequestError`.
   - **Fix:** Moved `await db.flush(); await db.refresh(...)` before `await db.commit()`, and centralized `set_pg_tenant_context` in `app/intelligence/rls.py` across `rag.py`, `orchestrator.py`, `worker.py`, and `routers/intelligence.py`.
2. **pgvector Column & HNSW Query Path (`rag.py`):**
   - `DocumentIngestionService` previously only populated JSON `embedding_vector` and computed cosine similarity in Python.
   - **Fix:** `DocumentIngestionService` now populates `pgvector_embedding` (`vector(384)`) on PostgreSQL, and `EmbeddingRepository.query_similar` executes real `pgvector` HNSW cosine-distance queries (`<=>`) on PostgreSQL with optional `exact_scan=True` for recall measurement.
3. **ONNX / PyTorch Tokenization Parity (`bert_classifier.py`):**
   - ONNX inference path did not load `AutoTokenizer` when `vocab.txt`/`tokenizer.json` existed and used a mismatched `max_length` for `_hash_tokenize`.
   - **Fix:** Aligned ONNX and PyTorch tokenization so both produce identical class labels and probabilities within `< 1e-3`.
4. **RAG Context Builder Schema Mismatch (`rag.py`):**
   - `RAGContextBuilder.build_context` passed unsupported `max_length` to `sanitize_untrusted_evidence` and returned `chunk_id` instead of `EvidenceReference` fields (`source_id`, `excerpt`).
   - **Fix:** Fixed `sanitize_untrusted_evidence` call and aligned `EvidenceReference` output.
5. **Concurrent Correlation Race (`orchestrator.py`):**
   - Under 10 concurrent investigations sharing a correlation bucket, simultaneous inserts hit `uq_investigation_tenant_correlation`.
   - **Fix:** Added `IntegrityError` rollback + RLS context re-bind + idempotent fetch of the winning `Investigation` and `RiskAssessment`.

---

## 4. Kafka Integration & End-to-End Pipeline

- **Topics Exercised:** `findings.analysis.requested.v1`, `findings.classified.v1`, `findings.anomaly.detected.v1`, `incidents.investigation.completed.v1`, `intelligence.failed.v1`, `intelligence.dlq.v1`.
- **Capabilities Verified on Live Kafka 3.9.0 (`aiokafka 0.10.0`):**
  - Consumer group `zeus-intelligence-worker-v1` with manual offset commits after DB persistence.
  - Duplicate message delivery deduplicated via `correlation_id` + DB uniqueness check (`completed=1`, `deduplicated=1`).
  - Malformed schema event routed to `intelligence.failed.v1` and `intelligence.dlq.v1` (`kafka_dlq_handled=1`).
  - Correlation ID propagated end-to-end into PostgreSQL `investigations.correlation_id` and `investigation_evidence`.

---

## 5. Measured Performance Benchmarks (Real Infrastructure)

| Operation | Sample Size | p50 (ms) | p95 (ms) | p99 (ms) | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **BERT Inference (PyTorch CPU)** | 30 | `0.866` | `19.763` | `20.623` | `prajjwal1/bert-tiny` fixture |
| **BERT Inference (ONNX Runtime CPU)** | 30 | `0.279` | `3.346` | `3.437` | `opset 14`, 3.1x faster p50 |
| **pgvector HNSW Cosine Query** | 25 | `0.968` | `1.666` | `2.598` | 30 multi-tenant docs (`vector_cosine_ops`) |
| **pgvector Exact Filtered Scan** | 25 | `1.207` | `1.652` | `2.026` | `enable_indexscan=off` |
| **E2E Investigation Orchestrator** | 10 | `240.303` | `251.057` | `251.057` | PostgreSQL+RLS+pgvector+ONNX BERT+Risk (mocked Gemini); 10 concurrent wall time `301.45 ms` |
| **Kafka Batch Consume + DLQ** | 1 batch | — | — | — | `11224.98 ms` wall time (includes group rebalance + 8s idle poll window) |

---

## 6. Security Audit Summary

- **Database Roles & RLS:** Verified `zeus_app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) against `FORCE ROW LEVEL SECURITY` on all 9 tenant-scoped intelligence tables.
- **Prompt Injection & PII Redaction:** `RAGContextBuilder` wraps retrieved chunks in `<rag_chunk>` / `<rag_chunk_flagged_injection>` delimiters and runs `redact_sensitive_text` before storage and prompt assembly.
- **Gemini Boundaries:** `store=False` enforced; `MINIMAL` reasoning and `thinking_budget` rejected; deterministic `RiskScoringEngine` remains independent of LLM output; chat UI cannot execute remediation.
- **Secrets & Logs:** No API keys or DB credentials exposed in frontend builds (`apps/dashboard-ui/dist`) or logs.

---

## 7. Remaining Limitations

1. **Live Gemini API (`gemini-4-hydrogen`):** `GEMINI_API_KEY` is not present in this sandbox; live authentication, real token billing, and live API latency remain unverified until run with a valid key.
2. **Live AWS Account:** `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` are not present; E2E validation used a synthetic AWS Security Hub OCSF `1.9.0` finding.
3. **Production BERT Checkpoint:** Tested with a real PyTorch + ONNX `prajjwal1/bert-tiny` artifact; fine-tuned production security weights must be evaluated on a held-out labelled incident corpus before production promotion.
