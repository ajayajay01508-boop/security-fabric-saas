"""Official MITRE ATT&CK STIX 2.1 integration using stix2 and evidence-aware edge/path mapping."""
from typing import Any

from stix2 import AttackPattern, Filter, MemoryStore

from app.attack_graph.contracts import (
    EdgeType,
    GraphEdgeContract,
    MappingKind,
    MitreMappingContract,
    MitreTechniqueContract,
    ProvenanceKind,
)

STIX_BUNDLE_VERSION = "enterprise-attack-stix-2.1-v16.1"

# Curated official Enterprise ATT&CK Cloud/IAM/Network techniques in STIX 2.1 format
_CURATED_ATTACK_PATTERNS: list[dict[str, Any]] = [
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--b17a1a56-e99c-403c-8948-561df0cffe81",
        "name": "Valid Accounts",
        "description": "Adversaries may obtain and abuse credentials of existing accounts to gain Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
            {"kill_chain_name": "mitre-attack", "phase_name": "privilege-escalation"},
        ],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1078", "url": "https://attack.mitre.org/techniques/T1078/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--c4ad009b-6e13-4419-8d21-918a1652de02",
        "name": "Valid Accounts: Cloud Accounts",
        "description": "Adversaries may obtain and abuse credentials of a cloud account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
            {"kill_chain_name": "mitre-attack", "phase_name": "privilege-escalation"},
        ],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1078.004", "url": "https://attack.mitre.org/techniques/T1078/004/"}
        ],
        "x_mitre_is_subtechnique": True,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--3f886f2a-874f-4333-b794-aa6075009b1c",
        "name": "Exploit Public-Facing Application",
        "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1190", "url": "https://attack.mitre.org/techniques/T1190/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--34b3f738-bd64-40e5-a112-29b0542bc8bf",
        "name": "External Remote Services",
        "description": "Adversaries may leverage external-facing remote services to initially access and/or persist within a network.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1133", "url": "https://attack.mitre.org/techniques/T1133/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--9e8b28c9-35fe-48ac-a14d-e6cc032dcbcd",
        "name": "Account Manipulation",
        "description": "Adversaries may manipulate accounts to maintain and/or elevate access to victim systems.",
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
            {"kill_chain_name": "mitre-attack", "phase_name": "privilege-escalation"},
        ],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1098", "url": "https://attack.mitre.org/techniques/T1098/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--29be378d-262d-4e99-b00d-852d573628e6",
        "name": "Unsecured Credentials: Cloud Instance Metadata API",
        "description": "Adversaries may attempt to access the Cloud Instance Metadata API to obtain credentials.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1552.005", "url": "https://attack.mitre.org/techniques/T1552/005/"}
        ],
        "x_mitre_is_subtechnique": True,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--3c4a2599-71ee-4405-ba1e-0e28414b4bc5",
        "name": "Data from Cloud Storage",
        "description": "Adversaries may access data from improperly secured cloud storage.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "collection"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1530", "url": "https://attack.mitre.org/techniques/T1530/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--f4c1826f-a322-41cd-9557-562100848c84",
        "name": "Trusted Relationship",
        "description": "Adversaries may breach or otherwise leverage organizations who have access to intended victims.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1199", "url": "https://attack.mitre.org/techniques/T1199/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
    {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--52f3d5a6-8a0f-4f82-977e-750abf90d0b0",
        "name": "Use Alternate Authentication Material",
        "description": "Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens.",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "lateral-movement"}],
        "external_references": [
            {"source_name": "mitre-attack", "external_id": "T1550", "url": "https://attack.mitre.org/techniques/T1550/"}
        ],
        "x_mitre_is_subtechnique": False,
    },
]

_EDGE_TO_MITRE: dict[EdgeType, tuple[str, str]] = {
    EdgeType.EXPOSED_TO_INTERNET: ("T1190", "Internet-exposed workload or storage endpoint"),
    EdgeType.ALLOWS_INGRESS_FROM: ("T1133", "Security group permits inbound 0.0.0.0/0 remote access"),
    EdgeType.RUNS_WITH_ROLE: ("T1552.005", "Compute workload runs with IAM instance profile/role"),
    EdgeType.CAN_ASSUME: ("T1078.004", "Identity or service can assume IAM role"),
    EdgeType.CROSS_ACCOUNT_TRUST: ("T1199", "Cross-account trust relationship allows external assumption"),
    EdgeType.PRIVILEGE_ESCALATION_POSSIBLE: ("T1098", "IAM permissions allow potential privilege escalation"),
    EdgeType.CAN_READ: ("T1530", "Identity permissions allow reading cloud storage or secrets"),
    EdgeType.CAN_DECRYPT: ("T1530", "Identity permissions allow KMS decryption of protected data"),
    EdgeType.ACCESS_ANALYZER_FINDING: ("T1078", "IAM Access Analyzer flagged external/unused access"),
    EdgeType.LATERAL_MOVEMENT_POSSIBLE: ("T1550", "Network or credential path enables lateral movement"),
}


class MitreStixRepository:
    """Loads official STIX 2.1 attack-pattern objects into a stix2 MemoryStore."""

    def __init__(self, stix_objects: list[dict[str, Any]] | None = None):
        raw = stix_objects or _CURATED_ATTACK_PATTERNS
        self._stix_objs = [AttackPattern(**obj, allow_custom=True) for obj in raw]
        self._store = MemoryStore(stix_data=self._stix_objs)
        self._by_id: dict[str, MitreTechniqueContract] = {}
        for ap in self._store.query([Filter("type", "=", "attack-pattern")]):
            ext_id = ""
            url = None
            for ref in getattr(ap, "external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id", "")
                    url = ref.get("url")
                    break
            if not ext_id:
                continue
            tactics = [
                phase.get("phase_name", "")
                for phase in getattr(ap, "kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ]
            self._by_id[ext_id] = MitreTechniqueContract(
                id=ext_id,
                stix_id=ap.id,
                name=ap.name,
                tactic=tactics[0] if tactics else "unknown",
                tactics=tactics,
                description=ap.description,
                stix_version=STIX_BUNDLE_VERSION,
                is_subtechnique=bool(getattr(ap, "x_mitre_is_subtechnique", False)),
                url=url,
            )

    def list_techniques(self) -> list[MitreTechniqueContract]:
        return sorted(self._by_id.values(), key=lambda t: t.id)

    def get(self, technique_id: str) -> MitreTechniqueContract | None:
        return self._by_id.get(technique_id)


class MitreMapper:
    """Maps attack-path edges to MITRE ATT&CK techniques with explicit evidence distinction."""

    def __init__(self, stix_repo: MitreStixRepository | None = None):
        self.stix_repo = stix_repo or MitreStixRepository()

    def map_edges(self, edges: list[GraphEdgeContract]) -> list[MitreMappingContract]:
        mappings: list[MitreMappingContract] = []
        seen: set[tuple[str, str]] = set()
        for edge in edges:
            spec = _EDGE_TO_MITRE.get(edge.edge_type)
            if not spec:
                continue
            tech_id, rationale = spec
            tech = self.stix_repo.get(tech_id)
            if tech is None:
                continue
            key = (tech.id, edge.evidence_ref)
            if key in seen:
                continue
            seen.add(key)

            # Distinguish directly observed vs potential association
            if edge.provenance in {ProvenanceKind.OBSERVED, ProvenanceKind.PROVIDER_REPORTED}:
                kind = MappingKind.DIRECTLY_OBSERVED
                conf = min(0.95, edge.confidence)
            elif edge.provenance == ProvenanceKind.ANALYST_HYPOTHESIS:
                kind = MappingKind.ANALYST_HYPOTHESIS
                conf = min(0.5, edge.confidence)
            else:
                kind = MappingKind.POTENTIAL_ASSOCIATION
                conf = min(0.8, edge.confidence * 0.85)

            mappings.append(
                MitreMappingContract(
                    technique_id=tech.id,
                    technique_name=tech.name,
                    tactic=tech.tactic,
                    mapping_kind=kind,
                    confidence=round(conf, 3),
                    evidence_ref=edge.evidence_ref or f"{edge.source_external_id}->{edge.target_external_id}",
                    rationale=rationale,
                    stix_version=tech.stix_version,
                )
            )
        return mappings
