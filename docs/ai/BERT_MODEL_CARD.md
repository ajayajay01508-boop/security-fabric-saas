# BERT Security Classifier Model Card

- **Architecture:** Hugging Face `AutoModelForSequenceClassification` (`transformers` + `torch`, optional `onnxruntime` export)
- **Taxonomy (8 classes):** `benign`, `suspicious_identity_activity`, `malicious_content`, `public_resource_exposure`, `privilege_escalation_signal`, `possible_data_exfiltration`, `suspicious_network_activity`, `unknown`
- **Calibration:** Temperature-scaled softmax probabilities (`temperature=1.15`).
- **Explicit Failure Policy:** If `ZEUS_BERT_MODEL_PATH` is unset or fails to load, `BertClassifier` returns `status="unavailable"` or `status="failed"` with `label="unknown"` and never falls back to undocumented rule heuristics.
- **Limitations:** A generic pretrained BERT checkpoint is not a trained cybersecurity classifier until fine-tuned on a versioned, leakage-free security dataset (`ModelEvaluationService`).
