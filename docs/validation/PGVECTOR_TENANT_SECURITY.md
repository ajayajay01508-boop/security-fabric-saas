# pgvector & Tenant RAG Security Validation Report

**Database Engine:** `PostgreSQL 15.20` + `pgvector 0.8.0`  
**Application Role Tested:** `zeus_app_user` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`)  

---

## 1. Schema, Extension & Index Verification

- `CREATE EXTENSION IF NOT EXISTS vector;` verified (`extversion = 0.8.0`).
- `security_embeddings.pgvector_embedding` verified as `vector(384)` matching `EmbeddingProvider` (`zeus-sec-embed-384`, dim `384`, L2-normalized).
- HNSW index verified in `pg_indexes`:
  - `ix_security_embeddings_pgvector ON public.security_embeddings USING hnsw (pgvector_embedding vector_cosine_ops)`

---

## 2. Row-Level Security (RLS) Enforcement Matrix

All 9 tenant-scoped intelligence tables verified in `pg_class` with `relrowsecurity = t` and `relforcerowsecurity = t`, and `pg_policies` enforcing `tenant_id::text = current_setting('app.current_tenant_id', true)`:

- `anomaly_results`
- `classification_results`
- `investigation_evidence`
- `investigations`
- `model_runs`
- `risk_assessments`
- `security_document_chunks`
- `security_documents`
- `security_embeddings`

(`model_evaluations` is global model-card metadata and intentionally not tenant-scoped.)

---

## 3. Multi-Tenant Isolation & Pooled Connection Tests (`zeus_app_user`)

| Test Case | Expected Behavior | Actual Result |
| :--- | :--- | :--- |
| **Tenant A (`A1`, `A2`) vs Tenant B (`B1`, `B2`) `SELECT` without `WHERE tenant_id`** | RLS returns only active tenant's rows | **Passed** (`2` rows for Tenant A, `0` Tenant B rows) |
| **Pooled Connection with Unset/Cleared `app.current_tenant_id`** | RLS returns `0` rows | **Passed** (`[]` returned after `clear_pg_tenant_context`) |
| **Cross-Tenant `INSERT` (`tenant_id = B` while context = `A`)** | Rejected by PostgreSQL RLS `WITH CHECK` | **Passed** (DB error raised, rolled back) |
| **Cross-Tenant RAG Retrieval (`secret-code-9911` from Tenant B)** | Tenant A receives `0` Tenant B chunks | **Passed** (`all(h.tenant_id == t_a)`) |
| **Tenant-Scoped `UPDATE` & `DELETE` (`B` targeting `A`'s doc)** | Denied (`None` / `False`) | **Passed** |
| **Owner `UPDATE` & `DELETE` (`A` targeting `A`'s doc)** | Succeeded (`pgvector_embedding` updated/deleted) | **Passed** |

---

## 4. ANN (HNSW) vs Exact Filtered Retrieval Evaluation

- **Corpus:** 30 multi-tenant documents (15 Tenant A, 15 Tenant B) with `top_k=4` across 25 queries.
- **HNSW Latency:** `p50 = 0.968 ms`, `p95 = 1.666 ms`, `p99 = 2.598 ms`.
- **Exact Filtered Scan Latency:** `p50 = 1.207 ms`, `p95 = 1.652 ms`, `p99 = 2.026 ms`.
- **Recall@4 (HNSW vs Exact):** `1.0000` (`100%`).
- **Scaling Note:** Because `ix_security_embeddings_pgvector` is a shared HNSW index across tenants with post-filtering by `tenant_id`, recall can degrade when a single tenant owns a small fraction of a 100k+ row table. Before scaling beyond ~50k chunks, enable `hnsw.iterative_scan` (pgvector `0.8.0+`) or partition `security_embeddings` by `tenant_id`.
