# MITRE ATT&CK STIX 2.1 Mapping (`enterprise-attack-stix-2.1-v16.1`)

## STIX 2.1 Integration
`MitreStixRepository` loads official STIX 2.1 `attack-pattern` objects into a `stix2.MemoryStore` and indexes Enterprise ATT&CK Cloud/IAM/Network techniques (`T1078`, `T1078.004`, `T1190`, `T1133`, `T1098`, `T1552.005`, `T1530`, `T1199`, `T1550`).

## Evidence Distinction (`mapping_kind`)
- `directly_observed`: Edge provenance is `observed` or `provider_reported` (e.g., open Security Group ingress `0.0.0.0/0` -> `T1133`, IAM Access Analyzer finding -> `T1078`).
- `potential_association`: Edge provenance is `policy_derived` or `inferred_potential` (e.g., `iam:PassRole` escalation -> `T1098`, policy-derived `can_read` -> `T1530`).
- `analyst_hypothesis`: Analyst-supplied hypothesis edges.
