"""Grounded Gemini 4 Hydrogen path explainer (never creates graph nodes/edges or alters risk scores)."""
import json
from datetime import UTC, datetime
from typing import Any

from app.attack_graph.contracts import AttackPathExplanation, AttackPathSummary
from app.intelligence.gemini_provider import (
    GeminiError,
    GeminiProvider,
    GeminiRequest,
    ReasoningLevel,
)


class GeminiPathExplainer:
    """Generates structured, evidence-grounded explanations for an existing AttackPathSummary."""

    def __init__(self, provider: GeminiProvider | None = None):
        self.provider = provider or GeminiProvider()

    def explain(
        self,
        path: AttackPathSummary,
        mitre_techniques: list[dict[str, Any]] | None = None,
    ) -> tuple[AttackPathExplanation | None, str]:
        """Return (explanation, status) where status is 'completed' or 'unavailable'/'error'."""
        if not self.provider.is_configured:
            return None, "unavailable"

        valid_refs = {
            s.evidence_ref for s in path.steps if s.evidence_ref
        } | {s.external_id for s in path.steps}

        prompt_payload = {
            "attack_path_id": path.id,
            "entry_type": path.entry_type,
            "target_asset_type": path.target_asset_type,
            "deterministic_risk_score": path.risk_score,
            "severity": path.severity,
            "steps": [
                {
                    "position": s.position,
                    "node": s.external_id,
                    "node_type": s.node_type.value,
                    "edge_type": s.edge_type.value if s.edge_type else None,
                    "provenance": s.provenance.value if s.provenance else None,
                    "evidence_ref": s.evidence_ref,
                }
                for s in path.steps
            ],
            "mitre_techniques": mitre_techniques or [],
            "required_json_keys": [
                "summary",
                "chokepoint_recommendation",
                "remediation_steps",
                "evidence_references",
            ],
        }
        req = GeminiRequest(
            system_instruction=(
                "You are Cloud Zeus Attack Graph Analyst. Explain ONLY the provided verified attack path "
                "using the exact evidence_references supplied. Do NOT invent new nodes, edges, or risk scores. "
                "Respond strictly as JSON with keys: summary, chokepoint_recommendation, remediation_steps (list), "
                "and evidence_references (list)."
            ),
            prompt=json.dumps(prompt_payload, default=str),
            reasoning_level=ReasoningLevel.HIGH,
            max_output_tokens=1024,
            response_schema_name="AttackPathExplanation",
        )
        try:
            resp = self.provider.generate_structured(req)
            parsed = resp.parsed_json or {}
            refs = [str(r) for r in parsed.get("evidence_references", []) if str(r) in valid_refs]
            if not refs:
                refs = sorted(valid_refs)[:5]
            explanation = AttackPathExplanation(
                attack_path_id=path.id,
                summary=str(parsed.get("summary") or "Evidence-backed attack path explanation."),
                chokepoint_recommendation=str(
                    parsed.get("chokepoint_recommendation") or "Restrict the highest-leverage intermediate edge."
                ),
                remediation_steps=[str(x) for x in parsed.get("remediation_steps", []) if x]
                or ["Review and restrict IAM/network permissions on the chokepoint edge."],
                evidence_references=refs,
                model_id=resp.model_id,
                generated_at=datetime.now(UTC),
            )
            return explanation, "completed"
        except GeminiError:
            return None, "error"
