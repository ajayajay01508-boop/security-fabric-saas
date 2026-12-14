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
        """Return (explanation, status) where status is 'completed', 'unavailable', 'rejected_ungrounded', or 'error'."""
        if not self.provider.is_configured:
            return None, "unavailable"

        valid_refs = {
            s.evidence_ref for s in path.steps if s.evidence_ref
        } | {s.external_id for s in path.steps}

        prompt_payload = {
            "attack_path_id": path.id,
            "snapshot_id": path.snapshot_id,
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
                "why_it_matters",
                "entry_point",
                "destination",
                "contributing_relationships",
                "supporting_evidence",
                "unverified_assumptions",
                "recommended_investigation",
                "risk_reduction_opportunities",
                "chokepoint_recommendation",
                "remediation_steps",
                "evidence_references",
            ],
        }
        req = GeminiRequest(
            system_instruction=(
                "You are Cloud Zeus Attack Graph Analyst. Explain ONLY the provided verified attack path "
                "using the exact evidence_references supplied. Distinguish observed relationships from inferred "
                "assumptions. Do NOT invent new nodes, edges, or risk scores. Respond strictly as JSON."
            ),
            prompt=json.dumps(prompt_payload, default=str),
            reasoning_level=ReasoningLevel.HIGH,
            max_output_tokens=1536,
            response_schema_name="AttackPathExplanation",
        )
        try:
            resp = self.provider.generate_structured(req)
            parsed = resp.parsed_json or {}
            raw_refs = [str(r) for r in parsed.get("evidence_references", []) if r]
            valid_only = [r for r in raw_refs if r in valid_refs]
            # Reject unsupported hypothesis if model returned refs that do not match path evidence
            if raw_refs and not valid_only:
                return None, "rejected_ungrounded"
            if not valid_only:
                valid_only = sorted(valid_refs)[:5]

            entry_label = path.steps[0].external_id if path.steps else path.entry_type
            dest_label = path.steps[-1].external_id if path.steps else path.target_asset_type
            inferred_assumptions = [
                f"Edge {s.edge_type.value} ({s.provenance.value}) requires runtime confirmation"
                for s in path.steps
                if s.edge_type and s.provenance and s.provenance.value in {"inferred_potential", "policy_derived"}
            ]

            explanation = AttackPathExplanation(
                attack_path_id=path.id,
                summary=str(parsed.get("summary") or "Evidence-backed attack path explanation."),
                why_it_matters=str(
                    parsed.get("why_it_matters")
                    or f"Connects {entry_label} to critical asset {dest_label} (score {path.risk_score})."
                ),
                entry_point=str(parsed.get("entry_point") or entry_label),
                destination=str(parsed.get("destination") or dest_label),
                contributing_relationships=[
                    str(x) for x in parsed.get("contributing_relationships", []) if x
                ]
                or [
                    f"{s.edge_type.value} ({s.provenance.value if s.provenance else 'observed'})"
                    for s in path.steps
                    if s.edge_type
                ],
                supporting_evidence=[str(x) for x in parsed.get("supporting_evidence", []) if x] or valid_only,
                unverified_assumptions=[str(x) for x in parsed.get("unverified_assumptions", []) if x]
                or inferred_assumptions,
                recommended_investigation=[
                    str(x) for x in parsed.get("recommended_investigation", []) if x
                ]
                or ["Verify CloudTrail activity and effective IAM permissions on the chokepoint principal."],
                risk_reduction_opportunities=[
                    str(x) for x in parsed.get("risk_reduction_opportunities", []) if x
                ]
                or [str(parsed.get("chokepoint_recommendation") or "Restrict the highest-leverage intermediate edge.")],
                chokepoint_recommendation=str(
                    parsed.get("chokepoint_recommendation") or "Restrict the highest-leverage intermediate edge."
                ),
                remediation_steps=[str(x) for x in parsed.get("remediation_steps", []) if x]
                or ["Review and restrict IAM/network permissions on the chokepoint edge."],
                evidence_references=valid_only,
                model_id=resp.model_id,
                generated_at=datetime.now(UTC),
            )
            return explanation, "completed"
        except GeminiError:
            return None, "error"
