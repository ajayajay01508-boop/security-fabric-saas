"""Provider-neutral Attack Graph contracts for Cloud Zeus 2.0."""
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class NodeType(StrEnum):
    EXTERNAL_PRINCIPAL = "external_principal"
    INTERNET_CIDR = "internet_cidr"
    CLOUD_ACCOUNT = "cloud_account"
    IAM_USER = "iam_user"
    IAM_ROLE = "iam_role"
    IAM_GROUP = "iam_group"
    IAM_POLICY = "iam_policy"
    SERVICE_PRINCIPAL = "service_principal"
    EC2_INSTANCE = "ec2_instance"
    LAMBDA_FUNCTION = "lambda_function"
    ECS_TASK = "ecs_task"
    EKS_CLUSTER = "eks_cluster"
    VPC = "vpc"
    SUBNET = "subnet"
    SECURITY_GROUP = "security_group"
    LOAD_BALANCER = "load_balancer"
    S3_BUCKET = "s3_bucket"
    RDS_INSTANCE = "rds_instance"
    KMS_KEY = "kms_key"
    SECRETS_MANAGER_SECRET = "secrets_manager_secret"


class EdgeType(StrEnum):
    EXPOSED_TO_INTERNET = "exposed_to_internet"
    ROUTES_TO = "routes_to"
    ALLOWS_INGRESS_FROM = "allows_ingress_from"
    ATTACHED_TO = "attached_to"
    RUNS_WITH_ROLE = "runs_with_role"
    CAN_ASSUME = "can_assume"
    HAS_POLICY = "has_policy"
    ALLOWS_ACTION_ON = "allows_action_on"
    DENIES_ACTION_ON = "denies_action_on"
    MEMBER_OF = "member_of"
    CROSS_ACCOUNT_TRUST = "cross_account_trust"
    ACCESS_ANALYZER_FINDING = "access_analyzer_finding"
    CAN_READ = "can_read"
    CAN_WRITE = "can_write"
    CAN_DECRYPT = "can_decrypt"
    LATERAL_MOVEMENT_POSSIBLE = "lateral_movement_possible"
    PRIVILEGE_ESCALATION_POSSIBLE = "privilege_escalation_possible"


class ProvenanceKind(StrEnum):
    OBSERVED = "observed"
    PROVIDER_REPORTED = "provider_reported"
    POLICY_DERIVED = "policy_derived"
    INFERRED_POTENTIAL = "inferred_potential"
    ANALYST_HYPOTHESIS = "analyst_hypothesis"


class EdgeStatus(StrEnum):
    ACTIVE = "active"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class MappingKind(StrEnum):
    DIRECTLY_OBSERVED = "directly_observed"
    POTENTIAL_ASSOCIATION = "potential_association"
    ANALYST_HYPOTHESIS = "analyst_hypothesis"


class GraphNodeContract(BaseModel):
    external_id: str = Field(min_length=2, max_length=512)
    node_type: NodeType
    label: str = Field(min_length=1, max_length=256)
    provider: str = "aws"
    account_id: str = "unknown"
    region: str = "global"
    source_service: str = "aws_discovery"
    provenance: ProvenanceKind = ProvenanceKind.OBSERVED
    is_internet_exposed: bool = False
    is_privileged: bool = False
    is_crown_jewel: bool = False
    risk_tier: str = "low"
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeContract(BaseModel):
    source_external_id: str = Field(min_length=2, max_length=512)
    target_external_id: str = Field(min_length=2, max_length=512)
    edge_type: EdgeType
    provenance: ProvenanceKind = ProvenanceKind.OBSERVED
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    status: EdgeStatus = EdgeStatus.ACTIVE
    evidence_ref: str = Field(default="", max_length=512)
    policy_condition: dict[str, Any] | None = None
    properties: dict[str, Any] = Field(default_factory=dict)


class AttackPathStep(BaseModel):
    position: int
    node_id: str
    external_id: str
    node_type: NodeType
    label: str
    edge_id: str | None = None
    edge_type: EdgeType | None = None
    provenance: ProvenanceKind | None = None
    evidence_ref: str | None = None


class AttackPathFactor(BaseModel):
    factor: str
    weight: float
    raw_value: Any
    contribution: float
    evidence_ref: str | None = None


class AttackPathSummary(BaseModel):
    id: str
    snapshot_id: str
    path_hash: str
    entry_node_id: str
    target_node_id: str
    entry_type: str
    target_asset_type: str
    hop_count: int
    risk_score: float
    severity: str
    scoring_version: str
    is_validated: bool
    validation_notes: str | None = None
    provenance_summary: dict[str, int] = Field(default_factory=dict)
    steps: list[AttackPathStep] = Field(default_factory=list)
    contributing_factors: list[AttackPathFactor] = Field(default_factory=list)
    created_at: datetime | None = None


class CriticalAssetContract(BaseModel):
    id: str
    node_id: str
    external_id: str
    label: str
    asset_type: NodeType
    criticality_tier: str
    reason: str
    exposure_summary: dict[str, Any] = Field(default_factory=dict)


class MitreTechniqueContract(BaseModel):
    id: str
    stix_id: str
    name: str
    tactic: str
    tactics: list[str] = Field(default_factory=list)
    description: str
    stix_version: str
    is_subtechnique: bool = False
    url: str | None = None


class MitreMappingContract(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    mapping_kind: MappingKind
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ref: str
    rationale: str
    stix_version: str


class AttackPathExplanation(BaseModel):
    attack_path_id: str
    summary: str
    why_it_matters: str = ""
    entry_point: str = ""
    destination: str = ""
    contributing_relationships: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    unverified_assumptions: list[str] = Field(default_factory=list)
    recommended_investigation: list[str] = Field(default_factory=list)
    risk_reduction_opportunities: list[str] = Field(default_factory=list)
    chokepoint_recommendation: str
    remediation_steps: list[str] = Field(min_length=1)
    evidence_references: list[str] = Field(min_length=1)
    model_id: str
    generated_at: datetime
