"""Cost-aware ZeusModelRouter with circuit breaking, deduplication, per-tenant budgets, and fallback."""
from dataclasses import dataclass, field
import time
from typing import Any

from app.intelligence.gemini_provider import (
    GeminiError,
    GeminiProvider,
    GeminiRequest,
    GeminiResponse,
    ReasoningLevel,
)
from app.intelligence.schemas import (
    ConfidenceMetadata,
    EvidenceReference,
    IncidentInvestigation,
    InvestigationStatusEnum,
    ModelMetadata,
    ObservedFact,
    SeverityEnum,
)


@dataclass
class TenantUsageState:
    calls_count: int = 0
    total_tokens: int = 0
    window_start: float = field(default_factory=time.time)
    calls_in_window: int = 0


class ZeusModelRouter:
    """Routes findings to BERT, Anomaly, and Gemini 4 Hydrogen with circuit breaking and tenant budgets."""

    def __init__(
        self,
        gemini_provider: GeminiProvider | None = None,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 60.0,
        max_calls_per_minute: int = 20,
        tenant_token_budget: int = 250_000,
    ):
        self.gemini = gemini_provider or GeminiProvider()
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.max_calls_per_minute = max_calls_per_minute
        self.tenant_token_budget = tenant_token_budget

        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._tenant_usage: dict[str, TenantUsageState] = {}
        self._dedup_cache: dict[str, IncidentInvestigation] = {}

    @property
    def circuit_open(self) -> bool:
        return time.time() < self._circuit_open_until

    def should_invoke_gemini(
        self,
        *,
        severity: str,
        anomaly_score: float,
        correlated_count: int,
        mapping_status: str,
        force_gemini: bool = False,
    ) -> tuple[bool, ReasoningLevel, str]:
        if force_gemini:
            lvl = ReasoningLevel.XHIGH if correlated_count > 0 or severity == "critical" else ReasoningLevel.HIGH
            return True, lvl, "explicit_investigation_request"
        if mapping_status != "mapped" and severity in {"info", "low"}:
            return False, ReasoningLevel.HIGH, "incomplete_low_severity_human_review"
        if severity in {"critical", "high"} or anomaly_score >= 0.65 or correlated_count > 0:
            lvl = ReasoningLevel.XHIGH if (severity == "critical" or correlated_count >= 2) else ReasoningLevel.HIGH
            return True, lvl, "high_risk_or_correlated"
        return False, ReasoningLevel.HIGH, "cost_aware_skip_low_signal"

    def _check_and_consume_budget(self, tenant_id: str) -> str | None:
        now = time.time()
        st = self._tenant_usage.setdefault(tenant_id, TenantUsageState(window_start=now))
        if now - st.window_start >= 60.0:
            st.window_start = now
            st.calls_in_window = 0
        if st.calls_in_window >= self.max_calls_per_minute:
            return "tenant_rate_limit_exceeded"
        if st.total_tokens >= self.tenant_token_budget:
            return "tenant_token_budget_exceeded"
        st.calls_in_window += 1
        st.calls_count += 1
        return None

    def get_usage_summary(self, tenant_id: str) -> dict[str, Any]:
        st = self._tenant_usage.get(tenant_id, TenantUsageState())
        return {
            "tenant_id": tenant_id,
            "calls_count": st.calls_count,
            "total_tokens": st.total_tokens,
            "token_budget": self.tenant_token_budget,
            "circuit_open": self.circuit_open,
        }

    def route_investigation(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        finding_ids: list[str],
        severity: SeverityEnum,
        mapping_status: str,
        anomaly_score: float,
        correlated_count: int,
        prompt: str,
        system_instruction: str,
        fallback_summary: str,
        fallback_evidence: list[EvidenceReference],
        force_gemini: bool = False,
    ) -> tuple[IncidentInvestigation, GeminiResponse | None, str | None]:
        if correlation_id in self._dedup_cache:
            return self._dedup_cache[correlation_id], None, None

        invoke, reasoning_level, route_reason = self.should_invoke_gemini(
            severity=severity.value,
            anomaly_score=anomaly_score,
            correlated_count=correlated_count,
            mapping_status=mapping_status,
            force_gemini=force_gemini,
        )

        if not invoke:
            status = (
                InvestigationStatusEnum.HUMAN_REVIEW_REQUIRED
                if mapping_status != "mapped"
                else InvestigationStatusEnum.PARTIAL
            )
            inv = IncidentInvestigation(
                investigation_id=correlation_id,
                tenant_id=tenant_id,
                finding_ids=finding_ids,
                severity=severity,
                status=status,
                summary=f"{fallback_summary} (Gemini skipped: {route_reason})",
                observed_facts=[
                    ObservedFact(
                        statement=fallback_summary,
                        evidence_ref=finding_ids[0],
                    )
                ],
                evidence_references=fallback_evidence,
                confidence_metadata=ConfidenceMetadata(
                    overall_confidence=0.6 if mapping_status == "mapped" else 0.35,
                    evidence_completeness=1.0 if mapping_status == "mapped" else 0.5,
                    calibration_note=f"Deterministic + ML pipeline ({route_reason})",
                ),
                model_metadata=ModelMetadata(
                    provider="zeus-router",
                    model_id="bert+iforest",
                    status=status.value,
                ),
            )
            return inv, None, route_reason

        if self.circuit_open or not self.gemini.is_configured:
            err_msg = "Gemini circuit breaker open" if self.circuit_open else "Gemini provider unavailable (credentials not configured)"
            inv = self._build_unavailable_investigation(
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                finding_ids=finding_ids,
                severity=severity,
                fallback_summary=fallback_summary,
                fallback_evidence=fallback_evidence,
                reason=err_msg,
            )
            return inv, None, err_msg

        budget_err = self._check_and_consume_budget(tenant_id)
        if budget_err:
            inv = self._build_unavailable_investigation(
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                finding_ids=finding_ids,
                severity=severity,
                fallback_summary=fallback_summary,
                fallback_evidence=fallback_evidence,
                reason=budget_err,
            )
            return inv, None, budget_err

        try:
            req = GeminiRequest(
                system_instruction=system_instruction,
                prompt=prompt,
                reasoning_level=reasoning_level,
                max_output_tokens=self.gemini.settings.max_output_tokens,
            )
            inv, resp = self.gemini.investigate(req=req, valid_finding_ids=set(finding_ids))
            self._consecutive_failures = 0
            st = self._tenant_usage[tenant_id]
            st.total_tokens += resp.usage.total_tokens
            self._dedup_cache[correlation_id] = inv
            return inv, resp, None
        except GeminiError as exc:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._circuit_open_until = time.time() + self.cooldown_seconds
            inv = self._build_unavailable_investigation(
                tenant_id=tenant_id,
                correlation_id=correlation_id,
                finding_ids=finding_ids,
                severity=severity,
                fallback_summary=fallback_summary,
                fallback_evidence=fallback_evidence,
                reason=str(exc),
                status=InvestigationStatusEnum.FAILED
                if exc.code in {"invalid_output", "ungrounded_evidence", "auth_error"}
                else InvestigationStatusEnum.UNAVAILABLE,
            )
            return inv, None, str(exc)

    def _build_unavailable_investigation(
        self,
        *,
        tenant_id: str,
        correlation_id: str,
        finding_ids: list[str],
        severity: SeverityEnum,
        fallback_summary: str,
        fallback_evidence: list[EvidenceReference],
        reason: str,
        status: InvestigationStatusEnum = InvestigationStatusEnum.UNAVAILABLE,
    ) -> IncidentInvestigation:
        return IncidentInvestigation(
            investigation_id=correlation_id,
            tenant_id=tenant_id,
            finding_ids=finding_ids,
            severity=severity,
            status=status,
            summary=f"{fallback_summary} [Gemini {status.value}: {reason}]",
            observed_facts=[
                ObservedFact(statement=fallback_summary, evidence_ref=finding_ids[0])
            ],
            evidence_references=fallback_evidence,
            confidence_metadata=ConfidenceMetadata(
                overall_confidence=0.5,
                evidence_completeness=0.8,
                calibration_note=f"Gemini {status.value}; BERT and deterministic risk retained",
            ),
            model_metadata=ModelMetadata(
                provider="google-genai",
                model_id=self.gemini.settings.model_id,
                status=status.value,
            ),
        )
