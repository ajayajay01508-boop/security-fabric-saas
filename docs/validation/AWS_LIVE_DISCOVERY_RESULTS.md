# AWS Live Discovery Results

## Status: UNAVAILABLE (Credential-Blocked)
- **Live Verified**: None (no AWS credentials, profile, or IMDS/web-identity token present in sandbox).
- **Mocked (Phase 4.5)**: `botocore.stub.Stubber` validated `sts:GetCallerIdentity`, `iam:ListUsers`/`ListRoles`/`ListGroups`/`ListRolePolicies`/`GetRolePolicy`/`SimulatePrincipalPolicy`, `s3:ListBuckets`/`GetPublicAccessBlock`/`GetBucketEncryption`/`GetBucketPolicy`, `accessanalyzer:ListAnalyzers`, and `ec2:DescribeVpcs` partial failure handling.
- **Not Tested Live**: Real account STS identity, multi-region EC2/VPC/ELBv2 topology, real S3/RDS/KMS/Secrets Manager metadata, real Access Analyzer `ListFindingsV2` pagination, and live `iam:SimulatePrincipalPolicy` comparison.
