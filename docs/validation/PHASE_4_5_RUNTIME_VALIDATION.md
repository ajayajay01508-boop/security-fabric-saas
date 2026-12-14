# Phase 4.5 Runtime Validation Report

## Scope & Environment
- **Branch**: `feat/cloud-zeus-4-runtime-validation` (branched from `cd058c4`)
- **Database**: PostgreSQL `15.20` (`security_fabric_val`) with non-owner `zeus_app_user` (`NOBYPASSRLS`) and `FORCE ROW LEVEL SECURITY` enabled on all 10 tenant-scoped Attack Graph tables.
- **Credentials**: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `GEMINI_API_KEY`, and `GOOGLE_API_KEY` are **UNSET** in this sandbox. Live AWS discovery and live Gemini 4 Hydrogen API calls were **not** executed; they are covered by `botocore.stub.Stubber`, mocked Interactions clients, and credential-gated live tests.

## Validation Summary
- **AWS Discovery (`botocore.stub.Stubber`)**: Validated STS `get_caller_identity`, IAM roles + inline policies (`list_role_policies`/`get_role_policy`), S3 metadata + `get_bucket_policy` (`NoSuchBucketPolicy` handled cleanly), Access Analyzer `list_analyzers`, partial regional failure (`UnauthorizedOperation` on EC2), and `AwsIamPolicySimulator` (`iam:SimulatePrincipalPolicy`).
- **Graph Lifecycle & Observability**: Verified historical `GraphSnapshot` retention, deleted-resource marking (`status="deleted"`), edge expiry (`status="expired"`), and Prometheus `/metrics` exposure (`zeus_attack_graph_ingestion_duration_seconds`, `zeus_attack_graph_traversal_duration_seconds`, `zeus_attack_graph_nodes_total`, `zeus_attack_graph_edges_total`, `zeus_attack_graph_paths_total`).
- **Frontend End-to-End (Playwright Chromium)**: Verified empty state, demo discovery ingestion, Overview chokepoints, Graph Explorer node search & provenance filtering, Attack Paths MITRE STIX 2.1 display, and Critical Assets. Fixed duplicate `<BrowserRouter>` and missing `<ToastProvider>` in `apps/dashboard-ui/src/App.tsx` discovered during E2E execution.
- **PostgreSQL `FORCE RLS`**: Verified cross-tenant isolation under non-owner `zeus_app_user` across `graph_nodes`, `graph_edges`, `attack_paths`, and `mitre_mappings`.
