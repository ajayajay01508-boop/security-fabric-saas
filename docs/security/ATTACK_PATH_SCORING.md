# Deterministic Attack Path Scoring (`path-risk-v1.0.0`)

`AttackPathScoringService` computes a reproducible `0–100` risk score completely independent of Gemini reasoning:

| Factor | Max Points | Basis |
| --- | ---: | --- |
| `entry_exposure` | 30 | `internet_cidr` or `is_internet_exposed` = 30; other external entry = 22 |
| `target_criticality` | 30 | Crown-jewel storage/secrets/KMS/RDS = 30; privileged IAM = 26; other = 15 |
| `path_shortness` | 15 | `max(4.0, 15.0 - (hops - 1) * 2.2)` |
| `escalation_and_trust_amplifiers` | 15 | `+8` `privilege_escalation_possible`, `+7` `cross_account_trust`, `+7` `access_analyzer_finding` (capped at 15) |
| `evidence_confidence` | 10 | `mean(edge.confidence) * 10.0` |

## Severity Thresholds
- **critical**: `>= 85.0`
- **high**: `>= 65.0`
- **medium**: `>= 40.0`
- **low**: `< 40.0`
