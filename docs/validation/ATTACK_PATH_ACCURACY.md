# Attack Path Accuracy & Scoring Validation

## Corpus Coverage (`tests/test_phase4_5_validation.py` & `tests/test_phase4_attack_graph.py`)
- **Single-hop & Multi-hop Paths**: Verified Internet -> S3 and Internet -> SG -> EC2 -> IAM Role -> S3/Secrets/KMS chains.
- **Cycles & Expired Edges**: Cycle-containing candidate paths are rejected by `PathValidationService`; `status="expired"` edges are excluded from traversal.
- **Explicit Deny Blocking**: `DENIES_ACTION_ON` edges are excluded during graph construction and rejected by `PathValidationService`.
- **Stale Evidence Penalty**: `AttackPathScoringService.score(..., stale_edge_count=N)` applies a bounded `-min(10.0, N * 4.0)` `stale_evidence_penalty` factor.
- **Deterministic Scoring (`path-risk-v1.0.0`)**: Reproducible across runs and independent of Gemini. Note: the 0–100 score is a deterministic severity/exposure heuristic, **not** a calibrated probability of exploitation.
