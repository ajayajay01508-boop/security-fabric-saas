"""Graph builders & normalization service transforming cloud discovery into provider-neutral graphs."""
from dataclasses import dataclass, field

from app.attack_graph.contracts import (
    EdgeType,
    GraphEdgeContract,
    GraphNodeContract,
    NodeType,
    ProvenanceKind,
)
from app.connectors.aws.discovery import DiscoverySnapshotPayload


@dataclass
class NormalizedGraphBundle:
    nodes: list[GraphNodeContract] = field(default_factory=list)
    edges: list[GraphEdgeContract] = field(default_factory=list)
    account_id: str = "unknown"
    region: str = "global"
    source_mode: str = "aws_live"


class IdentityGraphBuilder:
    """Builds IAM identity, policy, trust, and privilege-escalation graph elements."""

    def build(self, payload: DiscoverySnapshotPayload) -> tuple[list[GraphNodeContract], list[GraphEdgeContract]]:
        nodes: list[GraphNodeContract] = []
        edges: list[GraphEdgeContract] = []
        acct = payload.account_id

        # Cloud account root node
        acct_ext = f"arn:aws:iam::{acct}:root"
        nodes.append(
            GraphNodeContract(
                external_id=acct_ext,
                node_type=NodeType.CLOUD_ACCOUNT,
                label=f"AWS Account {acct}",
                account_id=acct,
                region="global",
                source_service="sts",
                provenance=ProvenanceKind.OBSERVED,
                risk_tier="medium",
                properties={"caller_arn": payload.caller_arn, "scp_available": payload.scp_available},
            )
        )

        # IAM Policies
        for pol_arn, pol in payload.iam_policies.items():
            nodes.append(
                GraphNodeContract(
                    external_id=pol_arn,
                    node_type=NodeType.IAM_POLICY,
                    label=pol.get("name", pol_arn.split("/")[-1]),
                    account_id=acct,
                    region="global",
                    source_service="iam",
                    provenance=ProvenanceKind.OBSERVED,
                    properties={"document": pol.get("document", {})},
                )
            )

        # IAM Groups
        for grp in payload.iam_groups:
            garn = grp.get("Arn") or f"arn:aws:iam::{acct}:group/{grp.get('GroupName', 'unknown')}"
            eval_perms = grp.get("evaluated_permissions", {})
            nodes.append(
                GraphNodeContract(
                    external_id=garn,
                    node_type=NodeType.IAM_GROUP,
                    label=grp.get("GroupName", "group"),
                    account_id=acct,
                    region="global",
                    source_service="iam",
                    provenance=ProvenanceKind.OBSERVED,
                    is_privileged=bool(eval_perms.get("has_wildcard_admin")),
                    risk_tier="high" if eval_perms.get("has_wildcard_admin") else "low",
                    properties={"evaluated_permissions": eval_perms},
                )
            )
            for pol in grp.get("attached_policies", []):
                edges.append(
                    GraphEdgeContract(
                        source_external_id=garn,
                        target_external_id=pol["PolicyArn"],
                        edge_type=EdgeType.HAS_POLICY,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"iam:group:{grp.get('GroupName')}:policy:{pol['PolicyArn']}",
                    )
                )

        # IAM Users
        for user in payload.iam_users:
            uarn = user.get("Arn") or f"arn:aws:iam::{acct}:user/{user.get('UserName', 'unknown')}"
            eval_perms = user.get("evaluated_permissions", {})
            nodes.append(
                GraphNodeContract(
                    external_id=uarn,
                    node_type=NodeType.IAM_USER,
                    label=user.get("UserName", "user"),
                    account_id=acct,
                    region="global",
                    source_service="iam",
                    provenance=ProvenanceKind.OBSERVED,
                    is_privileged=bool(eval_perms.get("has_wildcard_admin")),
                    risk_tier="high" if eval_perms.get("has_wildcard_admin") else "low",
                    properties={"evaluated_permissions": eval_perms},
                )
            )
            for gname in user.get("groups", []):
                garn = f"arn:aws:iam::{acct}:group/{gname}"
                edges.append(
                    GraphEdgeContract(
                        source_external_id=uarn,
                        target_external_id=garn,
                        edge_type=EdgeType.MEMBER_OF,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"iam:user:{user.get('UserName')}:group:{gname}",
                    )
                )
            for pol in user.get("attached_policies", []):
                edges.append(
                    GraphEdgeContract(
                        source_external_id=uarn,
                        target_external_id=pol["PolicyArn"],
                        edge_type=EdgeType.HAS_POLICY,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"iam:user:{user.get('UserName')}:policy:{pol['PolicyArn']}",
                    )
                )

        # IAM Roles & Trust Relationships
        for role in payload.iam_roles:
            rarn = role.get("Arn") or f"arn:aws:iam::{acct}:role/{role.get('RoleName', 'unknown')}"
            eval_perms = role.get("evaluated_permissions", {})
            is_priv = bool(eval_perms.get("has_wildcard_admin"))
            nodes.append(
                GraphNodeContract(
                    external_id=rarn,
                    node_type=NodeType.IAM_ROLE,
                    label=role.get("RoleName", "role"),
                    account_id=acct,
                    region="global",
                    source_service="iam",
                    provenance=ProvenanceKind.OBSERVED,
                    is_privileged=is_priv,
                    risk_tier="critical" if is_priv else "medium",
                    properties={"evaluated_permissions": eval_perms, "trust_policy": role.get("trust_policy", {})},
                )
            )
            for pol in role.get("attached_policies", []):
                edges.append(
                    GraphEdgeContract(
                        source_external_id=rarn,
                        target_external_id=pol["PolicyArn"],
                        edge_type=EdgeType.HAS_POLICY,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"iam:role:{role.get('RoleName')}:policy:{pol['PolicyArn']}",
                    )
                )

            # Parse trust policy
            trust = role.get("trust_policy", {})
            for stmt in trust.get("Statement", []) if isinstance(trust.get("Statement"), list) else []:
                if str(stmt.get("Effect", "")).capitalize() != "Allow":
                    continue
                principals = stmt.get("Principal", {})
                if isinstance(principals, str):
                    principals = {"AWS": [principals]}
                aws_prins = principals.get("AWS", [])
                if isinstance(aws_prins, str):
                    aws_prins = [aws_prins]
                for p in aws_prins:
                    is_cross = acct not in str(p) and str(p) != "*"
                    if str(p) == "*":
                        src_ext = "0.0.0.0/0"
                        nodes.append(
                            GraphNodeContract(
                                external_id=src_ext,
                                node_type=NodeType.EXTERNAL_PRINCIPAL,
                                label="Any AWS Principal (*)",
                                account_id="external",
                                source_service="iam",
                                provenance=ProvenanceKind.POLICY_DERIVED,
                                is_internet_exposed=True,
                                risk_tier="critical",
                            )
                        )
                    elif is_cross:
                        src_ext = str(p)
                        nodes.append(
                            GraphNodeContract(
                                external_id=src_ext,
                                node_type=NodeType.EXTERNAL_PRINCIPAL,
                                label=f"External Principal ({src_ext.split(':')[-1]})",
                                account_id="external",
                                source_service="iam",
                                provenance=ProvenanceKind.POLICY_DERIVED,
                                risk_tier="high",
                            )
                        )
                    else:
                        src_ext = str(p)

                    edges.append(
                        GraphEdgeContract(
                            source_external_id=src_ext,
                            target_external_id=rarn,
                            edge_type=EdgeType.CROSS_ACCOUNT_TRUST if is_cross else EdgeType.CAN_ASSUME,
                            provenance=ProvenanceKind.POLICY_DERIVED,
                            evidence_ref=f"iam:role:{role.get('RoleName')}:trust:{p}",
                            policy_condition=stmt.get("Condition"),
                        )
                    )

                svc_prins = principals.get("Service", [])
                if isinstance(svc_prins, str):
                    svc_prins = [svc_prins]
                for svc in svc_prins:
                    svc_ext = f"service:{svc}"
                    nodes.append(
                        GraphNodeContract(
                            external_id=svc_ext,
                            node_type=NodeType.SERVICE_PRINCIPAL,
                            label=svc,
                            account_id="aws",
                            source_service="iam",
                            provenance=ProvenanceKind.POLICY_DERIVED,
                        )
                    )
                    edges.append(
                        GraphEdgeContract(
                            source_external_id=svc_ext,
                            target_external_id=rarn,
                            edge_type=EdgeType.CAN_ASSUME,
                            provenance=ProvenanceKind.POLICY_DERIVED,
                            evidence_ref=f"iam:role:{role.get('RoleName')}:service:{svc}",
                        )
                    )

            # Privilege escalation inference (iam:PassRole + sts:AssumeRole or iam:AttachRolePolicy)
            allows = set(eval_perms.get("effective_allows", []))
            if ("iam:PassRole" in allows or "iam:*" in allows or "*" in allows) and not is_priv:
                # Connect to any privileged role in the account as inferred_potential
                for target_role in payload.iam_roles:
                    t_priv = bool((target_role.get("evaluated_permissions") or {}).get("has_wildcard_admin"))
                    t_arn = target_role.get("Arn")
                    if t_priv and t_arn and t_arn != rarn:
                        edges.append(
                            GraphEdgeContract(
                                source_external_id=rarn,
                                target_external_id=t_arn,
                                edge_type=EdgeType.PRIVILEGE_ESCALATION_POSSIBLE,
                                provenance=ProvenanceKind.INFERRED_POTENTIAL,
                                confidence=0.75 if not payload.scp_available else 0.9,
                                evidence_ref=f"policy:passrole:{rarn}->{t_arn}",
                                properties={"reason": "iam:PassRole to privileged role"},
                            )
                        )

        return nodes, edges


class NetworkGraphBuilder:
    """Builds VPC, subnet, security group, load balancer, and EC2/RDS network reachability."""

    def build(self, payload: DiscoverySnapshotPayload) -> tuple[list[GraphNodeContract], list[GraphEdgeContract]]:
        nodes: list[GraphNodeContract] = []
        edges: list[GraphEdgeContract] = []
        acct = payload.account_id
        reg = payload.region

        internet_ext = "cidr:0.0.0.0/0"
        has_internet_edge = False

        for vpc in payload.vpcs:
            vid = vpc.get("VpcId", "")
            nodes.append(
                GraphNodeContract(
                    external_id=vid,
                    node_type=NodeType.VPC,
                    label=vid,
                    account_id=acct,
                    region=reg,
                    source_service="ec2",
                    properties={"cidr": vpc.get("CidrBlock")},
                )
            )

        for subnet in payload.subnets:
            sid = subnet.get("SubnetId", "")
            nodes.append(
                GraphNodeContract(
                    external_id=sid,
                    node_type=NodeType.SUBNET,
                    label=sid,
                    account_id=acct,
                    region=reg,
                    source_service="ec2",
                    properties={"vpc_id": subnet.get("VpcId"), "cidr": subnet.get("CidrBlock")},
                )
            )
            if subnet.get("VpcId"):
                edges.append(
                    GraphEdgeContract(
                        source_external_id=sid,
                        target_external_id=subnet["VpcId"],
                        edge_type=EdgeType.ATTACHED_TO,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"ec2:subnet:{sid}:vpc:{subnet['VpcId']}",
                    )
                )

        sg_open_to_internet: set[str] = set()
        for sg in payload.security_groups:
            sgid = sg.get("GroupId", "")
            open_ports: list[str] = []
            for perm in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
                if "0.0.0.0/0" in cidrs:
                    from_p = perm.get("FromPort", "all")
                    to_p = perm.get("ToPort", "all")
                    open_ports.append(f"{from_p}-{to_p}")
            is_open = len(open_ports) > 0
            if is_open:
                sg_open_to_internet.add(sgid)
                has_internet_edge = True
            nodes.append(
                GraphNodeContract(
                    external_id=sgid,
                    node_type=NodeType.SECURITY_GROUP,
                    label=sg.get("GroupName", sgid),
                    account_id=acct,
                    region=reg,
                    source_service="ec2",
                    is_internet_exposed=is_open,
                    risk_tier="high" if is_open else "low",
                    properties={"open_ports": open_ports, "vpc_id": sg.get("VpcId")},
                )
            )
            if is_open:
                edges.append(
                    GraphEdgeContract(
                        source_external_id=internet_ext,
                        target_external_id=sgid,
                        edge_type=EdgeType.ALLOWS_INGRESS_FROM,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"ec2:sg:{sgid}:ingress:0.0.0.0/0",
                        properties={"open_ports": open_ports},
                    )
                )

        for lb in payload.load_balancers:
            lbarn = lb.get("LoadBalancerArn", "")
            scheme = lb.get("Scheme", "internal")
            exposed = scheme == "internet-facing"
            if exposed:
                has_internet_edge = True
            nodes.append(
                GraphNodeContract(
                    external_id=lbarn,
                    node_type=NodeType.LOAD_BALANCER,
                    label=lb.get("LoadBalancerName", lbarn),
                    account_id=acct,
                    region=reg,
                    source_service="elbv2",
                    is_internet_exposed=exposed,
                    risk_tier="high" if exposed else "low",
                    properties={"scheme": scheme, "dns_name": lb.get("DNSName")},
                )
            )
            if exposed:
                edges.append(
                    GraphEdgeContract(
                        source_external_id=internet_ext,
                        target_external_id=lbarn,
                        edge_type=EdgeType.EXPOSED_TO_INTERNET,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"elbv2:{lbarn}:internet-facing",
                    )
                )
            for sgid in lb.get("SecurityGroups", []):
                edges.append(
                    GraphEdgeContract(
                        source_external_id=lbarn,
                        target_external_id=sgid,
                        edge_type=EdgeType.ROUTES_TO,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"elbv2:{lbarn}:sg:{sgid}",
                    )
                )

        for inst in payload.ec2_instances:
            iid = inst.get("InstanceId", "")
            pub_ip = inst.get("PublicIpAddress")
            sgs = [g.get("GroupId") for g in inst.get("SecurityGroups", []) if g.get("GroupId")]
            exposed = bool(pub_ip) or any(g in sg_open_to_internet for g in sgs)
            if exposed and pub_ip:
                has_internet_edge = True
            nodes.append(
                GraphNodeContract(
                    external_id=iid,
                    node_type=NodeType.EC2_INSTANCE,
                    label=iid,
                    account_id=acct,
                    region=reg,
                    source_service="ec2",
                    is_internet_exposed=exposed,
                    risk_tier="high" if exposed else "medium",
                    properties={"public_ip": pub_ip, "vpc_id": inst.get("VpcId")},
                )
            )
            if pub_ip:
                edges.append(
                    GraphEdgeContract(
                        source_external_id=internet_ext,
                        target_external_id=iid,
                        edge_type=EdgeType.EXPOSED_TO_INTERNET,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"ec2:instance:{iid}:public_ip:{pub_ip}",
                    )
                )
            for sgid in sgs:
                edges.append(
                    GraphEdgeContract(
                        source_external_id=sgid,
                        target_external_id=iid,
                        edge_type=EdgeType.ROUTES_TO,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"ec2:sg:{sgid}:instance:{iid}",
                    )
                )
            role_arn = (inst.get("IamInstanceProfile") or {}).get("RoleArn")
            if role_arn:
                edges.append(
                    GraphEdgeContract(
                        source_external_id=iid,
                        target_external_id=role_arn,
                        edge_type=EdgeType.RUNS_WITH_ROLE,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"ec2:instance:{iid}:role:{role_arn}",
                    )
                )

        if has_internet_edge:
            nodes.append(
                GraphNodeContract(
                    external_id=internet_ext,
                    node_type=NodeType.INTERNET_CIDR,
                    label="Internet (0.0.0.0/0)",
                    account_id="external",
                    region="global",
                    source_service="ec2",
                    is_internet_exposed=True,
                    risk_tier="critical",
                )
            )

        return nodes, edges


class PermissionRelationshipBuilder:
    """Connects identities/compute to S3, RDS, KMS, Secrets Manager, and Access Analyzer findings."""

    def build(self, payload: DiscoverySnapshotPayload) -> tuple[list[GraphNodeContract], list[GraphEdgeContract]]:
        nodes: list[GraphNodeContract] = []
        edges: list[GraphEdgeContract] = []
        acct = payload.account_id
        reg = payload.region

        # Storage & Sensitive Nodes
        for b in payload.s3_buckets:
            name = b.get("Name", "")
            arn = f"arn:aws:s3:::{name}"
            is_pub = bool(b.get("IsPublic"))
            nodes.append(
                GraphNodeContract(
                    external_id=arn,
                    node_type=NodeType.S3_BUCKET,
                    label=name,
                    account_id=acct,
                    region=reg,
                    source_service="s3",
                    is_internet_exposed=is_pub,
                    is_crown_jewel=True,
                    risk_tier="critical" if is_pub else "high",
                    properties={"encrypted": bool(b.get("Encrypted")), "is_public": is_pub},
                )
            )
            if is_pub:
                edges.append(
                    GraphEdgeContract(
                        source_external_id="cidr:0.0.0.0/0",
                        target_external_id=arn,
                        edge_type=EdgeType.EXPOSED_TO_INTERNET,
                        provenance=ProvenanceKind.POLICY_DERIVED,
                        evidence_ref=f"s3:bucket:{name}:public_access_block",
                    )
                )

        for db in payload.rds_instances:
            arn = db.get("DBInstanceArn") or f"arn:aws:rds:{reg}:{acct}:db:{db.get('DBInstanceIdentifier')}"
            pub = bool(db.get("PubliclyAccessible"))
            nodes.append(
                GraphNodeContract(
                    external_id=arn,
                    node_type=NodeType.RDS_INSTANCE,
                    label=db.get("DBInstanceIdentifier", arn),
                    account_id=acct,
                    region=reg,
                    source_service="rds",
                    is_internet_exposed=pub,
                    is_crown_jewel=True,
                    risk_tier="critical" if pub else "high",
                    properties={"engine": db.get("Engine"), "encrypted": db.get("StorageEncrypted")},
                )
            )
            if pub:
                edges.append(
                    GraphEdgeContract(
                        source_external_id="cidr:0.0.0.0/0",
                        target_external_id=arn,
                        edge_type=EdgeType.EXPOSED_TO_INTERNET,
                        provenance=ProvenanceKind.OBSERVED,
                        evidence_ref=f"rds:{arn}:publicly_accessible",
                    )
                )

        for key in payload.kms_keys:
            arn = key.get("Arn") or f"arn:aws:kms:{reg}:{acct}:key/{key.get('KeyId')}"
            nodes.append(
                GraphNodeContract(
                    external_id=arn,
                    node_type=NodeType.KMS_KEY,
                    label=key.get("KeyId", arn),
                    account_id=acct,
                    region=reg,
                    source_service="kms",
                    is_crown_jewel=True,
                    risk_tier="high",
                    properties={"key_state": key.get("KeyState")},
                )
            )

        for sec in payload.secrets:
            arn = sec.get("ARN") or f"arn:aws:secretsmanager:{reg}:{acct}:secret:{sec.get('Name')}"
            nodes.append(
                GraphNodeContract(
                    external_id=arn,
                    node_type=NodeType.SECRETS_MANAGER_SECRET,
                    label=sec.get("Name", arn),
                    account_id=acct,
                    region=reg,
                    source_service="secretsmanager",
                    is_crown_jewel=True,
                    risk_tier="critical",
                    properties={"description": sec.get("Description", "")},
                )
            )

        # Link IAM roles/users to S3 / Secrets / KMS based on evaluated permissions
        all_identities = [
            (r.get("Arn"), r.get("evaluated_permissions", {})) for r in payload.iam_roles if r.get("Arn")
        ] + [
            (u.get("Arn"), u.get("evaluated_permissions", {})) for u in payload.iam_users if u.get("Arn")
        ]

        for ident_arn, perms in all_identities:
            allows = set(perms.get("effective_allows", []))
            is_admin = bool(perms.get("has_wildcard_admin"))
            certainty = perms.get("certainty_state", "potentially_grants_access")
            is_uncertain = certainty in {"access_uncertain", "potentially_grants_access"}
            edge_prov = (
                ProvenanceKind.INFERRED_POTENTIAL
                if is_uncertain
                else ProvenanceKind.POLICY_DERIVED
            )
            edge_conf = 0.65 if certainty == "access_uncertain" else (0.8 if is_uncertain else 0.95)
            if is_admin or any(a.startswith("s3:Get") or a == "s3:*" for a in allows):
                for b in payload.s3_buckets:
                    edges.append(
                        GraphEdgeContract(
                            source_external_id=ident_arn,
                            target_external_id=f"arn:aws:s3:::{b.get('Name')}",
                            edge_type=EdgeType.CAN_READ,
                            provenance=edge_prov,
                            confidence=edge_conf,
                            evidence_ref=f"iam:policy:{ident_arn}:s3_read",
                            properties={"certainty_state": certainty},
                        )
                    )
            if is_admin or any(a.startswith("secretsmanager:GetSecretValue") or a == "secretsmanager:*" for a in allows):
                for sec in payload.secrets:
                    s_arn = sec.get("ARN") or f"arn:aws:secretsmanager:{reg}:{acct}:secret:{sec.get('Name')}"
                    edges.append(
                        GraphEdgeContract(
                            source_external_id=ident_arn,
                            target_external_id=s_arn,
                            edge_type=EdgeType.CAN_READ,
                            provenance=ProvenanceKind.POLICY_DERIVED,
                            evidence_ref=f"iam:policy:{ident_arn}:secrets_read",
                        )
                    )
            if is_admin or any(a.startswith("kms:Decrypt") or a == "kms:*" for a in allows):
                for key in payload.kms_keys:
                    k_arn = key.get("Arn") or f"arn:aws:kms:{reg}:{acct}:key/{key.get('KeyId')}"
                    edges.append(
                        GraphEdgeContract(
                            source_external_id=ident_arn,
                            target_external_id=k_arn,
                            edge_type=EdgeType.CAN_DECRYPT,
                            provenance=ProvenanceKind.POLICY_DERIVED,
                            evidence_ref=f"iam:policy:{ident_arn}:kms_decrypt",
                        )
                    )

        # IAM Access Analyzer findings (provider_reported)
        for finding in payload.access_analyzer_findings:
            res_arn = finding.get("resource")
            fid = finding.get("id", "unknown")
            if not res_arn:
                continue
            ext_src = "external:access_analyzer_principal"
            nodes.append(
                GraphNodeContract(
                    external_id=ext_src,
                    node_type=NodeType.EXTERNAL_PRINCIPAL,
                    label="External Principal (Access Analyzer)",
                    account_id="external",
                    source_service="accessanalyzer",
                    provenance=ProvenanceKind.PROVIDER_REPORTED,
                    is_internet_exposed=True,
                    risk_tier="critical",
                )
            )
            edges.append(
                GraphEdgeContract(
                    source_external_id=ext_src,
                    target_external_id=res_arn,
                    edge_type=EdgeType.ACCESS_ANALYZER_FINDING,
                    provenance=ProvenanceKind.PROVIDER_REPORTED,
                    evidence_ref=f"accessanalyzer:finding:{fid}",
                    properties={"status": finding.get("status"), "finding_type": finding.get("findingType")},
                )
            )

        return nodes, edges


class GraphNormalizationService:
    """Combines Identity, Network, and Permission builders into a deduplicated NormalizedGraphBundle."""

    def __init__(self):
        self.identity_builder = IdentityGraphBuilder()
        self.network_builder = NetworkGraphBuilder()
        self.permission_builder = PermissionRelationshipBuilder()

    def normalize(self, payload: DiscoverySnapshotPayload) -> NormalizedGraphBundle:
        node_map: dict[str, GraphNodeContract] = {}
        edge_map: dict[tuple[str, str, EdgeType], GraphEdgeContract] = {}

        for builder in (self.identity_builder, self.network_builder, self.permission_builder):
            b_nodes, b_edges = builder.build(payload)
            for n in b_nodes:
                if n.external_id not in node_map:
                    node_map[n.external_id] = n
                else:
                    # Merge flags conservatively
                    existing = node_map[n.external_id]
                    existing.is_internet_exposed = existing.is_internet_exposed or n.is_internet_exposed
                    existing.is_privileged = existing.is_privileged or n.is_privileged
                    existing.is_crown_jewel = existing.is_crown_jewel or n.is_crown_jewel
            for e in b_edges:
                key = (e.source_external_id, e.target_external_id, e.edge_type)
                if key not in edge_map:
                    edge_map[key] = e

        # Filter out dangling edges whose endpoints were not discovered
        valid_edges = [
            e
            for e in edge_map.values()
            if e.source_external_id in node_map and e.target_external_id in node_map
        ]

        return NormalizedGraphBundle(
            nodes=list(node_map.values()),
            edges=valid_edges,
            account_id=payload.account_id,
            region=payload.region,
            source_mode=payload.source_mode,
        )
