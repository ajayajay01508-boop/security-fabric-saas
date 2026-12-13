# Zeus Intelligence Core Architecture (Phase 3)

Zeus Intelligence Core transforms ingested OCSF `1.9.0` AWS findings into evidence-backed, tenant-isolated security investigations.

## Pipeline Flow

```
REAL AWS FINDING (OCSF 1.9.0)
  -> BertClassifier (8-class security taxonomy, Hugging Face Transformers / ONNX)
  -> AnomalyDetector (IsolationForest on 8 structured numerical features)
  -> EventCorrelationEngine (deterministic tenant/account/resource/window grouping)
  -> EvidenceRetriever + RAGContextBuilder (tenant-isolated pgvector/SQLite retrieval)
  -> RiskScoringEngine (deterministic, versioned risk-v1.0.0)
  -> ZeusModelRouter (cost-aware routing, circuit breaker, per-tenant budgets)
  -> GeminiProvider (gemini-4-hydrogen Interactions API, store=False, HIGH/XHIGH)
  -> Persistent DB (003_zeus_intelligence_core) + Kafka (findings.classified.v1, incidents.investigation.completed.v1)
  -> React Zeus AI Analyst (/zeus)
```

## Components (`apps/api-gateway/app/intelligence/`)
- `gemini_provider.py`: `GeminiProvider`, `GeminiSettings`, `GeminiRequest`, `GeminiResponse`, `GeminiUsage`, `GeminiError`
- `bert_classifier.py`: `BertClassifier`, `BertConfigSettings`, `build_local_bert_fixture`
- `model_eval.py`: `ModelEvaluationService`, `validate_no_leakage`
- `anomaly_detector.py`: `AnomalyDetector`
- `correlation.py`: `EventCorrelationEngine`
- `risk_scoring.py`: `RiskScoringEngine`
- `rag.py`: `DocumentIngestionService`, `DocumentChunker`, `EmbeddingProvider`, `EmbeddingRepository`, `EvidenceRetriever`, `RAGContextBuilder`
- `router.py`: `ZeusModelRouter`
- `orchestrator.py`: `InvestigationOrchestrator`
- `worker.py`: `AIAnalysisWorker`
