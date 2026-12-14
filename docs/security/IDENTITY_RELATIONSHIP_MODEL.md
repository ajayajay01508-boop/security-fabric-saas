# Identity Relationship & Policy Evaluation Model

## Deterministic IAM Policy Evaluation
`evaluate_iam_statements()` in `apps/api-gateway/app/connectors/aws/discovery.py` evaluates attached IAM policies with the following rules:
1. **Explicit Deny Precedence**: Any `Effect: Deny` action (exact or wildcard-matched via `fnmatch`) overrides `Effect: Allow`.
2. **Permissions Boundaries**: When a role has a `PermissionsBoundary`, effective allowed actions are intersected with the boundary's allowed actions; wildcard admin flags are cleared unless the boundary also permits `*`.
3. **Trust Policies**: `AssumeRolePolicyDocument` statements emit `can_assume` (same-account or service principal) or `cross_account_trust` (external AWS account or `*` principal) edges with `provenance="policy_derived"`.
4. **Privilege Escalation Inference**: `iam:PassRole` on non-admin roles toward privileged roles emits `privilege_escalation_possible` with `provenance="inferred_potential"` and lowered confidence (`0.75` when SCP context is unavailable).
