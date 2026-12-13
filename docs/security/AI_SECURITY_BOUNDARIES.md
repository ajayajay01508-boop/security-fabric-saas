# AI Security Boundaries & Governance

1. **Non-Authority of AI Models:** Gemini 4 Hydrogen and BERT are reasoning/classification aids only. Enforceable severity and risk scores come from `RiskScoringEngine` (`risk-v1.0.0`), and remediation execution remains gated by OPA + human approval (out of scope for Phase 3 chat).
2. **Evidence Grounding:** `GeminiProvider.investigate()` rejects responses that fail `IncidentInvestigation` schema validation or lack `evidence_references` pointing to real `finding_id`s.
3. **Secret & PII Minimization:** `redact_sensitive_text()` and `minimize_finding_payload()` strip AWS keys, Google API keys, tokens, passwords, and emails before external model calls. API keys are never returned to the frontend.
4. **Prompt-Injection Defense:** Untrusted cloud logs and RAG chunks are wrapped in `<aws_finding>` / `<knowledge_chunk>` delimiters and flagged on injection patterns.
5. **Tenant Isolation:** Every intelligence table (`classification_results`, `anomaly_results`, `investigations`, `investigation_evidence`, `risk_assessments`, `model_runs`, `security_documents`, `security_document_chunks`, `security_embeddings`) enforces `tenant_id` filtering in FastAPI/SQLAlchemy and PostgreSQL RLS policies.
