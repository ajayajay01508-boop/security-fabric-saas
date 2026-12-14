# Tenant-Isolated RAG Data Flow

## 1. Ingestion (`DocumentIngestionService`)
1. Raw text is redacted (`redact_sensitive_text`) and bounded (`<= 100,000` chars).
2. `DocumentChunker` splits text into 500-char overlapping chunks (80-char overlap).
3. `EmbeddingProvider` (`zeus-sec-embed-384`, `1.0.0`, `dim=384`) generates normalized vectors.
4. `SecurityDocument`, `SecurityDocumentChunk`, and `SecurityEmbedding` rows are persisted with `tenant_id`, `source_type`, `source_reference`, `content_hash`, `embedding_model`, and `embedding_version`.

## 2. Database-Level Isolation (`003_zeus_intelligence_core`)
- Every vector and chunk query sets transaction-local PostgreSQL RLS context (`SET LOCAL app.current_tenant_id = :tid`) **and** applies an explicit `.where(SecurityEmbedding.tenant_id == tenant_id)` filter.
- On PostgreSQL, `pgvector` (`vector(384)`) with an HNSW cosine index is provisioned alongside `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`.

## 3. Prompt-Injection Defense (`RAGContextBuilder`)
- Retrieved chunks are passed through `sanitize_untrusted_evidence` and wrapped in `<knowledge_chunk>` (or `<knowledge_chunk_flagged_injection>` when override patterns are detected) so retrieved text is never treated as system instructions.
