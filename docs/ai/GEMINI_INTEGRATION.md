# Gemini 4 Hydrogen Integration (`gemini-4-hydrogen`)

- **Official Model ID:** `gemini-4-hydrogen`
- **SDK:** `google-genai >= 2.34.0` (verified `3.9.0` in `.venv`) via `client.interactions.create(...)`
- **Stateless Default:** `store=False` on all Interactions API calls unless explicitly documented otherwise.
- **Reasoning Levels:** Supports `HIGH` (default investigations) and `XHIGH` (critical or multi-finding correlated investigations). `MINIMAL` and `thinking_budget` are explicitly rejected.
- **Auth Modes:**
  - `api_key`: `GEMINI_API_KEY` or `GOOGLE_API_KEY`
  - `vertex_ai`: `GOOGLE_CLOUD_PROJECT` + `GOOGLE_CLOUD_LOCATION`
- **Activation:** Without runtime credentials, `GeminiProvider.is_configured` is `False`; `ZeusModelRouter` retains BERT + Anomaly + Deterministic Risk results and marks Gemini status as `unavailable` without fabricating output.
