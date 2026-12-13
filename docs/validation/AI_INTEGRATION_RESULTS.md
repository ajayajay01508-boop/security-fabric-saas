# AI Integration Results — Gemini 4 Hydrogen, BERT (PyTorch/ONNX) & Legacy Audit

**Branch:** `feat/cloud-zeus-3-runtime-validation`  
**Date:** 2026-12-13  

---

## 1. Gemini Provider (`gemini-4-hydrogen` via `google-genai 3.9.0`)

- **Live API Status:** **Not Verified** (`GEMINI_API_KEY` and `GOOGLE_API_KEY` are unset in this environment; no live external calls were fabricated).
- **Contract & Guardrail Verification (Passed):**
  - `store=False` enforced on Interactions API requests.
  - `HIGH` and `XHIGH` reasoning levels supported; `MINIMAL` rejected by `GeminiRequest` Pydantic validation.
  - `thinking_budget` explicitly rejected by `GeminiRequest`.
  - Unconfigured credentials raise `GeminiError("...unavailable...")` and `ZeusModelRouter` degrades gracefully without blocking deterministic `RiskScoringEngine` or BERT results.

---

## 2. BERT Classifier (`BertClassifier`) — PyTorch & ONNX Runtime

- **Artifacts Tested:** Real `prajjwal1/bert-tiny` `BertForSequenceClassification` PyTorch checkpoint + exported `opset 14` ONNX (`model.onnx`, `onnxruntime 1.32.0`).
- **PyTorch vs ONNX Parity:**
  - Tested across controlled multi-class security findings (S3 public access, Root IAM key, GuardDuty C2, CloudTrail disabled).
  - Labels matched 100% between PyTorch and ONNX Runtime; calibrated probabilities matched within `< 1e-3`.
  - Temperature calibration (`temperature=1.15`) produced 8-class probability distributions summing to `1.0`.
- **Edge-Case & Failure Handling:**
  - Empty/missing text -> `status="failed"` (explicit error, no silent heuristic fallback).
  - Excessively long input (`> 512` tokens) -> safely truncated to `max_length` and classified (`status="completed"`).
  - Missing/invalid model artifact path -> `status="unavailable"` with `load_error` populated.
- **Measured CPU Latency (N=30):**
  - PyTorch CPU: `p50 = 0.866 ms`, `p95 = 19.763 ms`, `p99 = 20.623 ms`.
  - ONNX Runtime CPU: `p50 = 0.279 ms`, `p95 = 3.346 ms`, `p99 = 3.437 ms`.

---

## 3. Legacy `services/ai-detection-engine/models/detector.pkl` Audit

- `detector.pkl` (serialized under `scikit-learn 1.4.2`) fails unpickling under `scikit-learn 1.9.1` (`AttributeError`), and `services/ai-detection-engine/detector.py` falls back to its legacy heuristic engine for backward compatibility.
- **Isolation Confirmed:** `apps/api-gateway/app/intelligence/bert_classifier.py` and `anomaly_detector.py` are completely isolated from `detector.pkl` and never label heuristic output as BERT output.
