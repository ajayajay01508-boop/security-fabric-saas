"""Pydantic data contracts for Zeus Intelligence Core (Phase 3)."""
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class SeverityEnum(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InvestigationStatusEnum(str, Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    HUMAN_REVIEW_REQUIRED = "human_review_required"


class ActionCategoryEnum(str, Enum):
    CONTAINMENT = "containment"
    INVESTIGATION = "investigation"
    HARDENING = "hardening"
    CREDENTIAL_ROTATION = "credential_rotation"
    POLICY_UPDATE = "policy_update"
    MONITORING = "monitoring"


class ThreatTaxonomyEnum(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS_IDENTITY_ACTIVITY = "suspicious_identity_activity"
    MALICIOUS_CONTENT = "malicious_content"
    PUBLIC_RESOURCE_EXPOSURE = "public_resource_exposure"
    PRIVILEGE_ESCALATION_SIGNAL = "privilege_escalation_signal"
    POSSIBLE_DATA_EXFILTRATION = "possible_data_exfiltration"
    SUSPICIOUS_NETWORK_ACTIVITY = "suspicious_network_activity"
    UNKNOWN = "unknown"


class EvidenceReference(BaseModel):
    source_type: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=256)
    excerpt: str = Field(min_length=1, max_length=1000)
    tenant_id: str | None = None


class ObservedFact(BaseModel):
    statement: str = Field(min_length=3, max_length=1000)
    evidence_ref: str = Field(min_length=1, max_length=256)


class InferenceItem(BaseModel):
    statement: str = Field(min_length=3, max_length=1000)
    supporting_fact_refs: list[str] = Field(default_factory=list)


class HypothesisItem(BaseModel):
    statement: str = Field(min_length=3, max_length=1000)
    requires_validation: bool = True
    validation_steps: list[str] = Field(default_factory=list)


class RecommendedAction(BaseModel):
    title: str = Field(min_length=2, max_length=256)
    category: ActionCategoryEnum
    priority: SeverityEnum = SeverityEnum.MEDIUM
    rationale: str = Field(min_length=3, max_length=1000)
    requires_human_approval: bool = True
    evidence_refs: list[str] = Field(default_factory=list)


class ConfidenceMetadata(BaseModel):
    overall_confidence: float = Field(ge=0.0, le=1.0)
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    calibration_note: str = ""


class ModelMetadata(BaseModel):
    provider: str
    model_id: str
    reasoning_level: str | None = None
    prompt_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    status: str = "completed"


class IncidentInvestigation(BaseModel):
    """Structured investigation output enforcing fact/inference/hypothesis/recommendation separation."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    tenant_id: str
    incident_id: str | None = None
    finding_ids: list[str] = Field(min_length=1)
    severity: SeverityEnum
    status: InvestigationStatusEnum = InvestigationStatusEnum.COMPLETED
    summary: str = Field(min_length=5, max_length=4000)
    observed_facts: list[ObservedFact] = Field(min_length=1)
    inferences: list[InferenceItem] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(min_length=1)
    suspicious_signals: list[str] = Field(default_factory=list)
    possible_attack_techniques: list[str] = Field(default_factory=list)
    risk_factors: list[str] = Field(default_factory=list)
    hypotheses: list[HypothesisItem] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    confidence_metadata: ConfidenceMetadata
    model_metadata: ModelMetadata
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ClassificationResultSchema(BaseModel):
    finding_id: str
    tenant_id: str
    label: ThreatTaxonomyEnum
    confidence: float = Field(ge=0.0, le=1.0)
    calibrated_probability: float = Field(ge=0.0, le=1.0)
    probabilities: dict[str, float] = Field(default_factory=dict)
    model_name: str
    model_version: str
    status: str = "completed"
    error: str | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AnomalyResultSchema(BaseModel):
    event_id: str
    anomaly_score: float = Field(ge=0.0, le=1.0)
    detector_name: str
    detector_version: str
    feature_references: dict[str, float]
    detected_signals: list[str] = Field(default_factory=list)
    is_anomalous: bool = False
    status: str = "completed"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RiskFactorContribution(BaseModel):
    factor: str
    weight: float
    raw_value: float | str
    contribution: float
    evidence_ref: str | None = None


class RiskBreakdown(BaseModel):
    score: float = Field(ge=0.0, le=100.0)
    severity: SeverityEnum
    contributing_factors: list[RiskFactorContribution]
    scoring_version: str
    evidence_references: list[str]
    assessment_timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ZeusQueryRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)
    finding_id: str | None = None
    incident_id: str | None = None


class ZeusQueryResponse(BaseModel):
    answer: str
    status: InvestigationStatusEnum
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    model_metadata: ModelMetadata


class KnowledgeSourceCreate(BaseModel):
    title: str = Field(min_length=2, max_length=256)
    source_type: str = Field(min_length=2, max_length=64)
    source_reference: str = Field(min_length=1, max_length=512)
    content: str = Field(min_length=10, max_length=100_000)
