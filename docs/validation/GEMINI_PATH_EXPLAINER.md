# Gemini Path Explainer Validation

## Grounding & Safety Controls (`app/attack_graph/explainer.py`)
- Reuses existing `GeminiProvider` (`gemini-4-hydrogen`, `Interactions API`, `store=False`).
- Never creates graph nodes or edges and never modifies deterministic `risk_score`.
- Structured output captures `why_it_matters`, `entry_point`, `destination`, `contributing_relationships`, `supporting_evidence`, `unverified_assumptions`, `recommended_investigation`, `risk_reduction_opportunities`, `chokepoint_recommendation`, `remediation_steps`, and `evidence_references`.
- **Unsupported Hypothesis Rejection**: If the model returns `evidence_references` that do not match the verified path's `evidence_ref` or `external_id` set, `GeminiPathExplainer.explain()` rejects the response (`status="rejected_ungrounded"`).

## Live Verification Status
- `test_gemini_explainer_rejects_ungrounded_references`: **Passed** (mocked Interactions client).
- `test_live_gemini_path_explanation`: **Skipped** in sandbox (`GEMINI_API_KEY` / `GOOGLE_API_KEY` unset).
