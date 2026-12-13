# IAM Effective Permission Validation

## 5-State Certainty Model
`evaluate_iam_statements()` in `apps/api-gateway/app/connectors/aws/discovery.py` classifies evaluated permissions into explicit certainty states rather than conflating policy presence with confirmed access:
1. `policy_statement_exists` / `potentially_grants_access`: Allow statement exists without an explicit Deny, but Organization SCPs or full context are not available.
2. `effective_permission_established`: Unconditional Allow after explicit Deny, Permissions Boundary, Session Policy, and Organization SCP intersections.
3. `access_observed`: Effective permission corroborated by observed runtime actions.
4. `access_uncertain`: Policy statement contains `Condition` blocks whose runtime context keys cannot be statically resolved; emitted as `provenance="inferred_potential"` with lowered confidence (`0.65`).
5. `implicit_deny` / `implicit_or_explicit_deny`: Default AWS implicit deny or explicit `Effect: Deny` override.

## AWS IAM Policy Simulator & Limitations
`AwsIamPolicySimulator` wraps `iam:SimulatePrincipalPolicy` (verified via `botocore.stub.Stubber`). Documented limitations:
- `SimulatePrincipalPolicy` does not automatically evaluate all resource-based policies or dynamic STS condition keys unless explicitly provided.
- Organization SCPs are not evaluated unless Organization context is attached.
