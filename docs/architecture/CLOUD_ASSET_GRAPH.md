# Cloud Asset Graph Schema & Provider-Neutral Contracts

## Node Types (20)
- **External & Entry**: `external_principal`, `internet_cidr`
- **Account & Identity**: `cloud_account`, `iam_user`, `iam_role`, `iam_group`, `iam_policy`, `service_principal`
- **Compute**: `ec2_instance`, `lambda_function`, `ecs_task`, `eks_cluster`
- **Network**: `vpc`, `subnet`, `security_group`, `load_balancer`
- **Storage & Sensitive**: `s3_bucket`, `rds_instance`, `kms_key`, `secrets_manager_secret`

## Edge Types (17)
- **Network Exposure**: `exposed_to_internet`, `routes_to`, `allows_ingress_from`, `attached_to`
- **Identity & Policy**: `runs_with_role`, `can_assume`, `has_policy`, `allows_action_on`, `denies_action_on`, `member_of`, `cross_account_trust`
- **Findings & Access**: `access_analyzer_finding`, `can_read`, `can_write`, `can_decrypt`
- **Inferred Potential**: `lateral_movement_possible`, `privilege_escalation_possible`

## PostgreSQL Tables (`004_zeus_attack_graph`)
- Tenant-scoped (all protected by `ENABLE` + `FORCE ROW LEVEL SECURITY` and composite `(tenant_id, ...)` FKs):
  `graph_snapshots`, `graph_ingestion_runs`, `graph_nodes`, `graph_edges`, `critical_assets`, `attack_paths`, `attack_path_nodes`, `attack_path_edges`, `attack_path_assessments`, `mitre_mappings`.
- Global STIX 2.1 catalog: `mitre_techniques`.
