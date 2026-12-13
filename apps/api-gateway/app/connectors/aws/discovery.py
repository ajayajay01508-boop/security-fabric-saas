"""Extended read-only AWS discovery collectors for Attack Graph Intelligence.

Strictly read-only:
- Never reads S3 object contents (GetObject) or Secrets Manager secret values (GetSecretValue).
- Never auto-creates paid IAM Access Analyzer analyzers.
- Evaluates IAM policies with explicit Deny, implicit Deny, conditions, permissions boundaries,
  session policies, resource-based policies, and organization SCP awareness.
"""
import fnmatch
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from app.connectors.aws.collectors import _is_access_denied
from app.connectors.aws.session import AwsSessionFactory


def _parse_policy_doc(doc: Any) -> dict[str, Any]:
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        try:
            return json.loads(doc)
        except json.JSONDecodeError:
            return {}
    return {}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _action_matches(pattern: str, action: str) -> bool:
    return fnmatch.fnmatch(action.lower(), pattern.lower())


def _extract_allow_actions(doc: dict[str, Any]) -> set[str]:
    allows: set[str] = set()
    for stmt in _as_list(doc.get("Statement")):
        if isinstance(stmt, dict) and str(stmt.get("Effect", "")).capitalize() == "Allow":
            allows.update(str(a) for a in _as_list(stmt.get("Action")))
    return allows


def _intersect_actions(base_allows: set[str], cap_allows: set[str]) -> set[str]:
    return {
        act
        for act in base_allows
        if any(_action_matches(cap, act) or _action_matches(act, cap) for cap in cap_allows)
    }


def evaluate_iam_statements(
    policy_docs: list[dict[str, Any]],
    boundary_doc: dict[str, Any] | None = None,
    inline_docs: list[dict[str, Any]] | None = None,
    resource_policy_docs: list[dict[str, Any]] | None = None,
    session_policy_doc: dict[str, Any] | None = None,
    scp_doc: dict[str, Any] | None = None,
    observed_actions: set[str] | None = None,
) -> dict[str, Any]:
    """Deterministic IAM policy evaluator with 5-state certainty classification.

    Certainty states:
      1. policy_statement_exists
      2. potentially_grants_access
      3. effective_permission_established
      4. access_observed
      5. access_uncertain
    """
    all_identity_docs = list(policy_docs) + list(inline_docs or [])
    all_docs = all_identity_docs + list(resource_policy_docs or [])

    allowed_actions: set[str] = set()
    denied_actions: set[str] = set()
    conditional_actions: set[str] = set()
    allowed_resources: dict[str, set[str]] = {}
    denied_resources: dict[str, set[str]] = {}
    has_wildcard_admin = False
    has_conditions = False

    for doc in all_docs:
        for stmt in _as_list(doc.get("Statement")):
            if not isinstance(stmt, dict):
                continue
            effect = str(stmt.get("Effect", "")).capitalize()
            actions = [str(a) for a in _as_list(stmt.get("Action"))]
            not_actions = [str(a) for a in _as_list(stmt.get("NotAction"))]
            resources = [str(r) for r in _as_list(stmt.get("Resource"))] or ["*"]
            stmt_cond = stmt.get("Condition")

            if not_actions and effect == "Allow":
                actions = ["*"]

            if effect == "Deny":
                for act in actions:
                    denied_actions.add(act)
                    denied_resources.setdefault(act, set()).update(resources)
            elif effect == "Allow":
                if stmt_cond:
                    has_conditions = True
                    conditional_actions.update(actions)
                for act in actions:
                    allowed_actions.add(act)
                    allowed_resources.setdefault(act, set()).update(resources)
                    if act in {"*", "*:*"} and "*" in resources and not stmt_cond:
                        has_wildcard_admin = True

    # 1. Explicit Deny overrides Allow; implicit Deny applies when no Allow matches
    effective_allows: set[str] = set()
    for act in allowed_actions:
        if any(_action_matches(d, act) for d in denied_actions):
            continue
        effective_allows.add(act)

    if any(_action_matches(d, "*") for d in denied_actions):
        has_wildcard_admin = False

    # 2. Permissions boundary intersection
    bounded_by_policy = False
    if boundary_doc:
        bounded_by_policy = True
        b_allows = _extract_allow_actions(boundary_doc)
        if b_allows:
            effective_allows = _intersect_actions(effective_allows, b_allows)
            if "*" not in b_allows and "*:*" not in b_allows:
                has_wildcard_admin = False
        else:
            effective_allows = set()
            has_wildcard_admin = False

    # 3. Session policy intersection
    if session_policy_doc:
        s_allows = _extract_allow_actions(session_policy_doc)
        effective_allows = _intersect_actions(effective_allows, s_allows) if s_allows else set()
        if "*" not in s_allows and "*:*" not in s_allows:
            has_wildcard_admin = False

    # 4. Organization SCP intersection (and explicit Deny in SCP)
    scp_evaluated = scp_doc is not None
    if scp_doc:
        for stmt in _as_list(scp_doc.get("Statement")):
            if isinstance(stmt, dict) and str(stmt.get("Effect", "")).capitalize() == "Deny":
                for act in [str(a) for a in _as_list(stmt.get("Action"))]:
                    denied_actions.add(act)
        effective_allows = {
            act for act in effective_allows if not any(_action_matches(d, act) for d in denied_actions)
        }
        scp_allows = _extract_allow_actions(scp_doc)
        if scp_allows:
            effective_allows = _intersect_actions(effective_allows, scp_allows)
            if "*" not in scp_allows and "*:*" not in scp_allows:
                has_wildcard_admin = False

    # 5. Classify certainty state per effective action
    obs = observed_actions or set()
    action_certainty: dict[str, str] = {}
    for act in sorted(effective_allows):
        if any(_action_matches(act, o) or _action_matches(o, act) for o in obs):
            action_certainty[act] = "access_observed"
        elif act in conditional_actions or has_conditions:
            action_certainty[act] = "access_uncertain"
        elif not scp_evaluated:
            action_certainty[act] = "potentially_grants_access"
        else:
            action_certainty[act] = "effective_permission_established"

    if not effective_allows and allowed_actions:
        overall_certainty = "implicit_or_explicit_deny"
    elif not effective_allows:
        overall_certainty = "implicit_deny"
    elif any(v == "access_observed" for v in action_certainty.values()):
        overall_certainty = "access_observed"
    elif any(v == "access_uncertain" for v in action_certainty.values()):
        overall_certainty = "access_uncertain"
    elif scp_evaluated:
        overall_certainty = "effective_permission_established"
    else:
        overall_certainty = "potentially_grants_access"

    return {
        "effective_allows": sorted(effective_allows),
        "explicit_denies": sorted(denied_actions),
        "implicit_deny_default": True,
        "allowed_resources": {k: sorted(v) for k, v in allowed_resources.items()},
        "denied_resources": {k: sorted(v) for k, v in denied_resources.items()},
        "has_wildcard_admin": has_wildcard_admin,
        "bounded_by_policy": bounded_by_policy,
        "has_conditions": has_conditions,
        "scp_evaluated": scp_evaluated,
        "certainty_state": overall_certainty,
        "action_certainty": action_certainty,
    }


class AwsIamPolicySimulator:
    """Compares local IAM evaluation against AWS iam:SimulatePrincipalPolicy (read-only).

    Limitations:
      - AWS SimulatePrincipalPolicy does not automatically evaluate all resource-based
        policies, dynamic STS session context keys, or Organization SCPs unless passed explicitly.
    """

    def __init__(self, session_factory: AwsSessionFactory):
        self.session_factory = session_factory

    def simulate(
        self,
        *,
        principal_arn: str,
        action_names: list[str],
        region: str = "ap-south-1",
    ) -> dict[str, Any]:
        iam = self.session_factory.get_client("iam", region)
        resp = iam.simulate_principal_policy(
            PolicySourceArn=principal_arn,
            ActionNames=action_names,
        )
        results = {}
        for item in resp.get("EvaluationResults", []):
            act = item.get("EvalActionName", "")
            dec = item.get("EvalDecision", "implicitDeny")
            results[act] = dec
        return {
            "principal_arn": principal_arn,
            "decisions": results,
            "simulator_limitations": [
                "Resource-based policies and dynamic STS condition keys require explicit context",
                "Organization SCPs are not automatically evaluated unless Organization context is attached",
            ],
        }


@dataclass
class DiscoverySnapshotPayload:
    account_id: str
    caller_arn: str
    region: str
    source_mode: str = "aws_live"  # "aws_live" or "synthetic_fixture"
    collected_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    iam_users: list[dict[str, Any]] = field(default_factory=list)
    iam_roles: list[dict[str, Any]] = field(default_factory=list)
    iam_groups: list[dict[str, Any]] = field(default_factory=list)
    iam_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    vpcs: list[dict[str, Any]] = field(default_factory=list)
    subnets: list[dict[str, Any]] = field(default_factory=list)
    route_tables: list[dict[str, Any]] = field(default_factory=list)
    internet_gateways: list[dict[str, Any]] = field(default_factory=list)
    network_interfaces: list[dict[str, Any]] = field(default_factory=list)
    security_groups: list[dict[str, Any]] = field(default_factory=list)
    network_acls: list[dict[str, Any]] = field(default_factory=list)
    ec2_instances: list[dict[str, Any]] = field(default_factory=list)
    load_balancers: list[dict[str, Any]] = field(default_factory=list)
    s3_buckets: list[dict[str, Any]] = field(default_factory=list)
    rds_instances: list[dict[str, Any]] = field(default_factory=list)
    kms_keys: list[dict[str, Any]] = field(default_factory=list)
    secrets: list[dict[str, Any]] = field(default_factory=list)
    access_analyzer_findings: list[dict[str, Any]] = field(default_factory=list)
    analyzers_found: int = 0
    scp_available: bool = False
    services_checked: list[str] = field(default_factory=list)
    permissions_status: dict[str, bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class AwsAttackGraphDiscovery:
    """Orchestrates read-only AWS IAM, Network, Storage/Sensitive, and Access Analyzer discovery."""

    def __init__(self, session_factory: AwsSessionFactory, max_items: int = 200):
        self.session_factory = session_factory
        self.max_items = max_items

    def collect(self, region: str = "ap-south-1") -> DiscoverySnapshotPayload:
        account_id = "unknown"
        caller_arn = "unknown"
        services_checked: list[str] = []
        permissions_status: dict[str, bool] = {}
        errors: list[str] = []

        # 1. Account Context (STS)
        try:
            sts = self.session_factory.get_client("sts", region)
            ident = sts.get_caller_identity()
            account_id = ident.get("Account", "unknown")
            caller_arn = ident.get("Arn", "unknown")
            services_checked.append("sts")
            permissions_status["sts"] = True
        except (ClientError, BotoCoreError, Exception) as exc:
            permissions_status["sts"] = False
            errors.append(f"sts: {exc}")

        payload = DiscoverySnapshotPayload(
            account_id=account_id,
            caller_arn=caller_arn,
            region=region,
            source_mode="aws_live",
            services_checked=services_checked,
            permissions_status=permissions_status,
            errors=errors,
        )

        self._collect_iam(payload, region)
        self._collect_network(payload, region)
        self._collect_storage_sensitive(payload, region)
        self._collect_access_analyzer(payload, region)
        return payload

    def _collect_iam(self, payload: DiscoverySnapshotPayload, region: str) -> None:
        payload.services_checked.append("iam")
        try:
            iam = self.session_factory.get_client("iam", region)
            users = iam.list_users(MaxItems=self.max_items).get("Users", [])
            roles = iam.list_roles(MaxItems=self.max_items).get("Roles", [])
            groups = iam.list_groups(MaxItems=self.max_items).get("Groups", [])

            policy_docs: dict[str, dict[str, Any]] = {}

            def _fetch_policy_doc(policy_arn: str) -> dict[str, Any] | None:
                if policy_arn in policy_docs:
                    return policy_docs[policy_arn]["document"]
                try:
                    pol = iam.get_policy(PolicyArn=policy_arn).get("Policy", {})
                    ver_id = pol.get("DefaultVersionId", "v1")
                    ver = iam.get_policy_version(PolicyArn=policy_arn, VersionId=ver_id).get(
                        "PolicyVersion", {}
                    )
                    doc = _parse_policy_doc(ver.get("Document"))
                    policy_docs[policy_arn] = {
                        "arn": policy_arn,
                        "name": pol.get("PolicyName", policy_arn.split("/")[-1]),
                        "document": doc,
                    }
                    return doc
                except (ClientError, BotoCoreError):
                    return None

            def _fetch_inline(kind: str, name: str) -> list[dict[str, Any]]:
                docs: list[dict[str, Any]] = []
                try:
                    if kind == "user" and hasattr(iam, "list_user_policies"):
                        for pname in iam.list_user_policies(UserName=name).get("PolicyNames", []):
                            pdoc = iam.get_user_policy(UserName=name, PolicyName=pname).get("PolicyDocument")
                            docs.append(_parse_policy_doc(pdoc))
                    elif kind == "role" and hasattr(iam, "list_role_policies"):
                        for pname in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
                            pdoc = iam.get_role_policy(RoleName=name, PolicyName=pname).get("PolicyDocument")
                            docs.append(_parse_policy_doc(pdoc))
                    elif kind == "group" and hasattr(iam, "list_group_policies"):
                        for pname in iam.list_group_policies(GroupName=name).get("PolicyNames", []):
                            pdoc = iam.get_group_policy(GroupName=name, PolicyName=pname).get("PolicyDocument")
                            docs.append(_parse_policy_doc(pdoc))
                except (ClientError, BotoCoreError):
                    pass
                return docs

            for user in users:
                uname = user.get("UserName", "")
                attached = iam.list_attached_user_policies(UserName=uname).get("AttachedPolicies", [])
                user_groups = iam.list_groups_for_user(UserName=uname).get("Groups", [])
                docs = [d for p in attached if (d := _fetch_policy_doc(p["PolicyArn"]))]
                inline_docs = _fetch_inline("user", uname)
                user["attached_policies"] = attached
                user["inline_policies_count"] = len(inline_docs)
                user["groups"] = [g.get("GroupName") for g in user_groups]
                user["evaluated_permissions"] = evaluate_iam_statements(docs, inline_docs=inline_docs)
                payload.iam_users.append(user)

            for role in roles:
                rname = role.get("RoleName", "")
                attached = iam.list_attached_role_policies(RoleName=rname).get("AttachedPolicies", [])
                docs = [d for p in attached if (d := _fetch_policy_doc(p["PolicyArn"]))]
                inline_docs = _fetch_inline("role", rname)
                boundary_arn = (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
                boundary_doc = _fetch_policy_doc(boundary_arn) if boundary_arn else None
                role["trust_policy"] = _parse_policy_doc(role.get("AssumeRolePolicyDocument"))
                role["attached_policies"] = attached
                role["inline_policies_count"] = len(inline_docs)
                role["evaluated_permissions"] = evaluate_iam_statements(
                    docs, boundary_doc=boundary_doc, inline_docs=inline_docs
                )
                payload.iam_roles.append(role)

            for grp in groups:
                gname = grp.get("GroupName", "")
                attached = iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", [])
                docs = [d for p in attached if (d := _fetch_policy_doc(p["PolicyArn"]))]
                inline_docs = _fetch_inline("group", gname)
                grp["attached_policies"] = attached
                grp["inline_policies_count"] = len(inline_docs)
                grp["evaluated_permissions"] = evaluate_iam_statements(docs, inline_docs=inline_docs)
                payload.iam_groups.append(grp)

            payload.iam_policies = policy_docs
            payload.permissions_status["iam"] = True
        except ClientError as exc:
            payload.permissions_status["iam"] = not _is_access_denied(exc)
            payload.errors.append(f"iam: {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["iam"] = False
            payload.errors.append(f"iam: {exc}")

    def _collect_network(self, payload: DiscoverySnapshotPayload, region: str) -> None:
        payload.services_checked.append("ec2_network")
        try:
            ec2 = self.session_factory.get_client("ec2", region)
            payload.vpcs = ec2.describe_vpcs().get("Vpcs", [])
            payload.subnets = ec2.describe_subnets().get("Subnets", [])
            payload.route_tables = ec2.describe_route_tables().get("RouteTables", [])
            payload.internet_gateways = ec2.describe_internet_gateways().get("InternetGateways", [])
            payload.network_interfaces = ec2.describe_network_interfaces().get("NetworkInterfaces", [])
            payload.security_groups = ec2.describe_security_groups().get("SecurityGroups", [])
            payload.network_acls = ec2.describe_network_acls().get("NetworkAcls", [])
            reservations = ec2.describe_instances().get("Reservations", [])
            for res in reservations:
                payload.ec2_instances.extend(res.get("Instances", []))
            payload.permissions_status["ec2_network"] = True
        except ClientError as exc:
            payload.permissions_status["ec2_network"] = not _is_access_denied(exc)
            payload.errors.append(f"ec2_network({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["ec2_network"] = False
            payload.errors.append(f"ec2_network({region}): {exc}")

        payload.services_checked.append("elbv2")
        try:
            elbv2 = self.session_factory.get_client("elbv2", region)
            payload.load_balancers = elbv2.describe_load_balancers().get("LoadBalancers", [])
            payload.permissions_status["elbv2"] = True
        except ClientError as exc:
            payload.permissions_status["elbv2"] = not _is_access_denied(exc)
            payload.errors.append(f"elbv2({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["elbv2"] = False
            payload.errors.append(f"elbv2({region}): {exc}")

    def _collect_storage_sensitive(self, payload: DiscoverySnapshotPayload, region: str) -> None:
        # S3 metadata & bucket policy only — never GetObject
        payload.services_checked.append("s3")
        try:
            s3 = self.session_factory.get_client("s3", region)
            buckets = s3.list_buckets().get("Buckets", [])
            for b in buckets[: self.max_items]:
                name = b.get("Name", "")
                is_public = False
                encrypted = False
                bucket_policy: dict[str, Any] = {}
                try:
                    pab = s3.get_public_access_block(Bucket=name).get(
                        "PublicAccessBlockConfiguration", {}
                    )
                    is_public = not all(
                        [
                            pab.get("BlockPublicAcls", False),
                            pab.get("IgnorePublicAcls", False),
                            pab.get("BlockPublicPolicy", False),
                            pab.get("RestrictPublicBuckets", False),
                        ]
                    )
                except (ClientError, BotoCoreError):
                    is_public = True
                try:
                    s3.get_bucket_encryption(Bucket=name)
                    encrypted = True
                except (ClientError, BotoCoreError):
                    encrypted = False
                if hasattr(s3, "get_bucket_policy"):
                    try:
                        pol_raw = s3.get_bucket_policy(Bucket=name).get("Policy")
                        bucket_policy = _parse_policy_doc(pol_raw)
                    except (ClientError, BotoCoreError):
                        bucket_policy = {}
                payload.s3_buckets.append(
                    {
                        "Name": name,
                        "IsPublic": is_public,
                        "Encrypted": encrypted,
                        "BucketPolicy": bucket_policy,
                    }
                )
            payload.permissions_status["s3"] = True
        except ClientError as exc:
            payload.permissions_status["s3"] = not _is_access_denied(exc)
            payload.errors.append(f"s3: {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["s3"] = False
            payload.errors.append(f"s3: {exc}")

        # RDS metadata only
        payload.services_checked.append("rds")
        try:
            rds = self.session_factory.get_client("rds", region)
            payload.rds_instances = rds.describe_db_instances().get("DBInstances", [])
            payload.permissions_status["rds"] = True
        except ClientError as exc:
            payload.permissions_status["rds"] = not _is_access_denied(exc)
            payload.errors.append(f"rds({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["rds"] = False
            payload.errors.append(f"rds({region}): {exc}")

        # KMS metadata only
        payload.services_checked.append("kms")
        try:
            kms = self.session_factory.get_client("kms", region)
            for k in kms.list_keys(Limit=100).get("Keys", []):
                kid = k.get("KeyId", "")
                meta = kms.describe_key(KeyId=kid).get("KeyMetadata", {})
                payload.kms_keys.append(meta)
            payload.permissions_status["kms"] = True
        except ClientError as exc:
            payload.permissions_status["kms"] = not _is_access_denied(exc)
            payload.errors.append(f"kms({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["kms"] = False
            payload.errors.append(f"kms({region}): {exc}")

        # Secrets Manager metadata only — NEVER GetSecretValue
        payload.services_checked.append("secretsmanager")
        try:
            sm = self.session_factory.get_client("secretsmanager", region)
            payload.secrets = sm.list_secrets(MaxResults=100).get("SecretList", [])
            payload.permissions_status["secretsmanager"] = True
        except ClientError as exc:
            payload.permissions_status["secretsmanager"] = not _is_access_denied(exc)
            payload.errors.append(f"secretsmanager({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["secretsmanager"] = False
            payload.errors.append(f"secretsmanager({region}): {exc}")

    def _collect_access_analyzer(self, payload: DiscoverySnapshotPayload, region: str) -> None:
        """Read-only IAM Access Analyzer ListFindingsV2. Never auto-creates paid analyzers."""
        payload.services_checked.append("accessanalyzer")
        try:
            aa = self.session_factory.get_client("accessanalyzer", region)
            analyzers = aa.list_analyzers().get("analyzers", [])
            payload.analyzers_found = len(analyzers)
            for analyzer in analyzers:
                arn = analyzer.get("arn")
                if not arn:
                    continue
                if hasattr(aa, "list_findings_v2"):
                    resp = aa.list_findings_v2(analyzerArn=arn, maxResults=100)
                else:
                    resp = aa.list_findings(analyzerArn=arn, maxResults=100)
                payload.access_analyzer_findings.extend(resp.get("findings", []))
            payload.permissions_status["accessanalyzer"] = True
        except ClientError as exc:
            payload.permissions_status["accessanalyzer"] = not _is_access_denied(exc)
            payload.errors.append(f"accessanalyzer({region}): {exc}")
        except (BotoCoreError, Exception) as exc:
            payload.permissions_status["accessanalyzer"] = False
            payload.errors.append(f"accessanalyzer({region}): {exc}")
