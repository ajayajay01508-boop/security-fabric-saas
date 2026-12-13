"""Deterministic, versioned risk scoring engine independent of Gemini reasoning."""
from app.intelligence.schemas import RiskBreakdown, RiskFactorContribution, SeverityEnum

SCORING_VERSION = "risk-v1.0.0"

BASE_SEVERITY_SCORE = {
    "info": 10.0,
    "low": 25.0,
    "medium": 50.0,
    "high": 75.0,
    "critical": 92.0,
}


class RiskScoringEngine:
    """Computes an explainable 0-100 risk score from deterministic security signals."""

    def score(
        self,
        *,
        finding_id: str,
        provider_severity: str,
        mapping_status: str = "mapped",
        anomaly_score: float = 0.0,
        detected_signals: list[str] | None = None,
        correlated_count: int = 0,
        bert_label: str = "unknown",
        bert_confidence: float = 0.0,
    ) -> RiskBreakdown:
        sev_key = (provider_severity or "info").lower()
        base = BASE_SEVERITY_SCORE.get(sev_key, 10.0)
        signals = set(detected_signals or [])

        factors: list[RiskFactorContribution] = [
            RiskFactorContribution(
                factor="provider_severity",
                weight=0.55,
                raw_value=sev_key,
                contribution=round(base * 0.55, 2),
                evidence_ref=finding_id,
            )
        ]

        exposure_pts = 15.0 if (
            "public_exposure_signal" in signals or bert_label == "public_resource_exposure"
        ) else 0.0
        factors.append(
            RiskFactorContribution(
                factor="exposure_signal",
                weight=1.0,
                raw_value=exposure_pts > 0,
                contribution=exposure_pts,
                evidence_ref=finding_id,
            )
        )

        priv_pts = 12.0 if (
            "privilege_change_signal" in signals or bert_label == "privilege_escalation_signal"
        ) else 0.0
        factors.append(
            RiskFactorContribution(
                factor="identity_privilege_signal",
                weight=1.0,
                raw_value=priv_pts > 0,
                contribution=priv_pts,
                evidence_ref=finding_id,
            )
        )

        corr_pts = min(10.0, float(correlated_count) * 3.0)
        factors.append(
            RiskFactorContribution(
                factor="event_correlation",
                weight=1.0,
                raw_value=correlated_count,
                contribution=round(corr_pts, 2),
                evidence_ref=finding_id,
            )
        )

        anom_pts = round(min(10.0, max(0.0, anomaly_score) * 10.0), 2)
        factors.append(
            RiskFactorContribution(
                factor="behavioral_anomaly",
                weight=0.10,
                raw_value=round(anomaly_score, 4),
                contribution=anom_pts,
                evidence_ref=finding_id,
            )
        )

        completeness_adj = 0.0 if mapping_status == "mapped" else -5.0
        factors.append(
            RiskFactorContribution(
                factor="evidence_completeness",
                weight=1.0,
                raw_value=mapping_status,
                contribution=completeness_adj,
                evidence_ref=finding_id,
            )
        )

        raw_total = sum(f.contribution for f in factors)
        # Small bounded adjustment when BERT identifies high-risk threat class with high confidence
        if bert_label in {"possible_data_exfiltration", "malicious_content"} and bert_confidence >= 0.6:
            raw_total += 5.0
            factors.append(
                RiskFactorContribution(
                    factor="bert_threat_signal",
                    weight=1.0,
                    raw_value=f"{bert_label}:{bert_confidence:.2f}",
                    contribution=5.0,
                    evidence_ref=finding_id,
                )
            )

        final_score = round(max(0.0, min(100.0, raw_total)), 2)

        if final_score >= 85.0:
            out_sev = SeverityEnum.CRITICAL
        elif final_score >= 65.0:
            out_sev = SeverityEnum.HIGH
        elif final_score >= 40.0:
            out_sev = SeverityEnum.MEDIUM
        elif final_score >= 20.0:
            out_sev = SeverityEnum.LOW
        else:
            out_sev = SeverityEnum.INFO

        return RiskBreakdown(
            score=final_score,
            severity=out_sev,
            contributing_factors=factors,
            scoring_version=SCORING_VERSION,
            evidence_references=[finding_id],
        )
