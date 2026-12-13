# Model Evaluation & Artifact Audit

## 1. Legacy `detector.pkl` Audit
- Inspected `services/ai-detection-engine/models/detector.pkl`: pickled under `scikit-learn==1.4.2`, which fails to unpickle under `scikit-learn==1.9.1` (`AttributeError: Can't get attribute '__pyx_unpickle_CyHalfBinomialLoss'`).
- The artifact is quarantined/documented; `services/ai-detection-engine/detector.py` preserves its fallback for legacy unit tests, while Phase 3 introduces `BertClassifier` and `AnomalyDetector` (`IsolationForest` fitted cleanly in-process on structured features).

## 2. Phase 3 Evaluation Framework (`app/intelligence/model_eval.py`)
- **Leakage Prevention:** `validate_no_leakage()` hashes normalized texts across train/validation/test splits and rejects any overlap.
- **Metrics:** Per-class precision & recall, macro F1, weighted F1, confusion matrix, PR-AUC, false-positive rate, Expected Calibration Error (ECE), average inference latency (ms), and model size (bytes).
- **Persistence:** Evaluation runs are stored in `model_evaluations`.
