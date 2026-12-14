# AWS Read-Only IAM Policy & Trust Setup

Cloud Zeus 2.0 requires **read-only** AWS access during Phase 2 ingestion. Never grant write, delete, or remediation permissions to the ingestion role.

## 1. Trust Policy (STS AssumeRole with ExternalId)

Replace `<CLOUD_ZEUS_CALLER_ACCOUNT_ID>` and `<TENANT_EXTERNAL_ID>`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::<CLOUD_ZEUS_CALLER_ACCOUNT_ID>:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<TENANT_EXTERNAL_ID>"
        }
      }
    }
  ]
}
```

## 2. Least-Privilege Read-Only Permissions Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudZeusReadOnlySecurityIngestion",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "securityhub:GetFindings",
        "securityhub:GetFindingsV2",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings",
        "cloudtrail:LookupEvents",
        "config:DescribeConfigRules",
        "config:DescribeComplianceByConfigRule",
        "config:GetComplianceDetailsByConfigRule",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock"
      ],
      "Resource": "*"
    }
  ]
}
```

## 3. Credential Handling Rules
- Never store static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` in the database, API responses, or Git.
- `AwsCredentialProvider` resolves either the runtime IAM role / environment chain or STS `AssumeRole` with `role_arn` + `external_id`.
- `external_id` is accepted on connection creation (`POST /api/v1/cloud/aws/connections`) and is **never** returned in `CloudConnectionResponse`.
