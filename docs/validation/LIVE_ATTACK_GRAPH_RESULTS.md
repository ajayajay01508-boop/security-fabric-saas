# Live Attack Graph Results

## Status: NOT TESTED LIVE (Credential-Blocked on AWS & Gemini)
- **Live Verified (Infrastructure)**: PostgreSQL `15.20` schema (`004_zeus_attack_graph`), `FORCE ROW LEVEL SECURITY` with non-owner `zeus_app_user`, NetworkX traversal engine, deterministic `path-risk-v1.0.0` scoring, STIX 2.1 MITRE mapping, and Prometheus `/metrics`.
- **Not Tested**: Real AWS resource ingestion -> live Attack Path computation -> live Gemini explanation -> live React `AttackGraphPage` rendering.
- **Phase 5 Entry Gate**: Remains **LOCKED** until authorized non-production AWS and Gemini credentials are supplied and `tests/integration/test_phase4_6_live_integrations.py` passes live.
