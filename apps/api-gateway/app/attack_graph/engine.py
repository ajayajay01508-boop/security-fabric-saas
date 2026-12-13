"""Attack Graph traversal, validation, critical asset discovery, and deterministic path scoring."""
import hashlib
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

import networkx as nx

from app.attack_graph.contracts import (
    AttackPathFactor,
    EdgeStatus,
    EdgeType,
    GraphEdgeContract,
    GraphNodeContract,
    NodeType,
)

PATH_SCORING_VERSION = "path-risk-v1.0.0"

ENTRY_NODE_TYPES = {
    NodeType.INTERNET_CIDR.value,
    NodeType.EXTERNAL_PRINCIPAL.value,
}

CROWN_JEWEL_TYPES = {
    NodeType.S3_BUCKET.value,
    NodeType.RDS_INSTANCE.value,
    NodeType.KMS_KEY.value,
    NodeType.SECRETS_MANAGER_SECRET.value,
    NodeType.CLOUD_ACCOUNT.value,
}

EDGE_WEIGHTS = {
    EdgeType.EXPOSED_TO_INTERNET.value: 1.0,
    EdgeType.ALLOWS_INGRESS_FROM.value: 1.0,
    EdgeType.ACCESS_ANALYZER_FINDING.value: 1.0,
    EdgeType.CROSS_ACCOUNT_TRUST.value: 1.1,
    EdgeType.ROUTES_TO.value: 1.2,
    EdgeType.RUNS_WITH_ROLE.value: 1.2,
    EdgeType.CAN_ASSUME.value: 1.3,
    EdgeType.PRIVILEGE_ESCALATION_POSSIBLE.value: 1.5,
    EdgeType.CAN_READ.value: 1.2,
    EdgeType.CAN_WRITE.value: 1.2,
    EdgeType.CAN_DECRYPT.value: 1.2,
    EdgeType.LATERAL_MOVEMENT_POSSIBLE.value: 1.6,
}


@dataclass
class ComputedCriticalAsset:
    external_id: str
    asset_type: str
    criticality_tier: str
    reason: str
    exposure_summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class ComputedAttackPath:
    path_hash: str
    entry_external_id: str
    target_external_id: str
    entry_type: str
    target_asset_type: str
    node_external_ids: list[str]
    edges: list[GraphEdgeContract]
    hop_count: int
    risk_score: float
    severity: str
    scoring_version: str
    contributing_factors: list[AttackPathFactor]
    is_validated: bool
    validation_notes: str
    provenance_summary: dict[str, int]


class CriticalAssetDiscovery:
    """Identifies crown-jewel and high-value targets from normalized graph nodes."""

    def identify(
        self,
        nodes: list[GraphNodeContract],
        edges: list[GraphEdgeContract],
    ) -> list[ComputedCriticalAsset]:
        inbound_count: dict[str, int] = {}
        exposed_targets: set[str] = set()
        for e in edges:
            if e.status != EdgeStatus.ACTIVE:
                continue
            inbound_count[e.target_external_id] = inbound_count.get(e.target_external_id, 0) + 1
            if e.edge_type in {EdgeType.EXPOSED_TO_INTERNET, EdgeType.ACCESS_ANALYZER_FINDING}:
                exposed_targets.add(e.target_external_id)

        results: list[ComputedCriticalAsset] = []
        for n in nodes:
            nt = n.node_type.value
            if n.is_crown_jewel or n.is_privileged or nt in CROWN_JEWEL_TYPES:
                tier = "crown_jewel" if (nt in {
                    NodeType.S3_BUCKET.value,
                    NodeType.RDS_INSTANCE.value,
                    NodeType.SECRETS_MANAGER_SECRET.value,
                    NodeType.KMS_KEY.value,
                } or n.is_privileged) else "high"
                reasons = []
                if nt in CROWN_JEWEL_TYPES:
                    reasons.append(f"Sensitive asset type ({nt})")
                if n.is_privileged:
                    reasons.append("Privileged IAM identity")
                if n.is_internet_exposed or n.external_id in exposed_targets:
                    reasons.append("Directly internet-exposed or external access finding")
                results.append(
                    ComputedCriticalAsset(
                        external_id=n.external_id,
                        asset_type=nt,
                        criticality_tier=tier,
                        reason="; ".join(reasons) or "High-value cloud resource",
                        exposure_summary={
                            "is_internet_exposed": n.is_internet_exposed or n.external_id in exposed_targets,
                            "inbound_edges": inbound_count.get(n.external_id, 0),
                            "is_privileged": n.is_privileged,
                        },
                    )
                )
        return results


class PathValidationService:
    """Validates candidate paths against explicit Deny edges and inactive status."""

    def validate(
        self,
        node_seq: list[str],
        edge_seq: list[GraphEdgeContract],
        node_map: dict[str, GraphNodeContract],
    ) -> tuple[bool, str]:
        if len(node_seq) < 2 or len(edge_seq) != len(node_seq) - 1:
            return False, "Invalid path length or disconnected steps"
        if len(set(node_seq)) != len(node_seq):
            return False, "Cycle detected in path"
        for edge in edge_seq:
            if edge.status != EdgeStatus.ACTIVE:
                return False, f"Inactive edge {edge.edge_type.value} ({edge.status.value})"
            if edge.edge_type == EdgeType.DENIES_ACTION_ON:
                return False, "Explicit Deny edge blocks traversal"
        target_node = node_map.get(node_seq[-1])
        if target_node is None:
            return False, "Missing target node"
        return True, "Validated active evidence-backed path"


class AttackPathScoringService:
    """Deterministic, versioned attack path risk scoring (independent of Gemini)."""

    def score(
        self,
        *,
        entry_node: GraphNodeContract,
        target_node: GraphNodeContract,
        edges: list[GraphEdgeContract],
        stale_edge_count: int = 0,
    ) -> tuple[float, str, list[AttackPathFactor]]:
        factors: list[AttackPathFactor] = []

        # 1. Entry exposure (0 - 30)
        entry_pts = 30.0 if (
            entry_node.node_type == NodeType.INTERNET_CIDR or entry_node.is_internet_exposed
        ) else 22.0
        factors.append(
            AttackPathFactor(
                factor="entry_exposure",
                weight=1.0,
                raw_value=entry_node.node_type.value,
                contribution=entry_pts,
                evidence_ref=entry_node.external_id,
            )
        )

        # 2. Target criticality (0 - 30)
        if target_node.is_crown_jewel or target_node.node_type in {
            NodeType.SECRETS_MANAGER_SECRET,
            NodeType.RDS_INSTANCE,
            NodeType.S3_BUCKET,
            NodeType.KMS_KEY,
        }:
            target_pts = 30.0
        elif target_node.is_privileged:
            target_pts = 26.0
        else:
            target_pts = 15.0
        factors.append(
            AttackPathFactor(
                factor="target_criticality",
                weight=1.0,
                raw_value=target_node.node_type.value,
                contribution=target_pts,
                evidence_ref=target_node.external_id,
            )
        )

        # 3. Hop count penalty (shorter paths are easier to exploit; 0 - 15)
        hops = max(1, len(edges))
        hop_pts = round(max(4.0, 15.0 - (hops - 1) * 2.2), 2)
        factors.append(
            AttackPathFactor(
                factor="path_shortness",
                weight=1.0,
                raw_value=hops,
                contribution=hop_pts,
                evidence_ref=edges[0].evidence_ref if edges else None,
            )
        )

        # 4. Privilege escalation / cross-account / access-analyzer amplifiers (0 - 15)
        edge_types = {e.edge_type for e in edges}
        amp_pts = 0.0
        if EdgeType.PRIVILEGE_ESCALATION_POSSIBLE in edge_types:
            amp_pts += 8.0
        if EdgeType.CROSS_ACCOUNT_TRUST in edge_types:
            amp_pts += 7.0
        if EdgeType.ACCESS_ANALYZER_FINDING in edge_types:
            amp_pts += 7.0
        amp_pts = min(15.0, amp_pts)
        factors.append(
            AttackPathFactor(
                factor="escalation_and_trust_amplifiers",
                weight=1.0,
                raw_value=sorted(et.value for et in edge_types),
                contribution=amp_pts,
            )
        )

        # 5. Evidence confidence (0 - 10)
        avg_conf = sum(e.confidence for e in edges) / len(edges) if edges else 0.5
        conf_pts = round(avg_conf * 10.0, 2)
        factors.append(
            AttackPathFactor(
                factor="evidence_confidence",
                weight=1.0,
                raw_value=round(avg_conf, 3),
                contribution=conf_pts,
            )
        )

        if stale_edge_count > 0:
            stale_pen = -min(10.0, float(stale_edge_count) * 4.0)
            factors.append(
                AttackPathFactor(
                    factor="stale_evidence_penalty",
                    weight=1.0,
                    raw_value=stale_edge_count,
                    contribution=stale_pen,
                )
            )

        total = round(max(0.0, min(100.0, sum(f.contribution for f in factors))), 2)
        if total >= 85.0:
            sev = "critical"
        elif total >= 65.0:
            sev = "high"
        elif total >= 40.0:
            sev = "medium"
        else:
            sev = "low"
        return total, sev, factors


class GraphTraversalService:
    """NetworkX-backed bounded path discovery with cycle prevention and K-shortest paths."""

    def __init__(self, max_depth: int = 6, k_per_pair: int = 3, max_paths_total: int = 200):
        self.max_depth = max_depth
        self.k_per_pair = k_per_pair
        self.max_paths_total = max_paths_total

    def build_nx_graph(
        self,
        nodes: list[GraphNodeContract],
        edges: list[GraphEdgeContract],
    ) -> nx.DiGraph:
        g = nx.DiGraph()
        for n in nodes:
            g.add_node(n.external_id, contract=n)
        for e in edges:
            if e.status != EdgeStatus.ACTIVE:
                continue
            if e.edge_type == EdgeType.DENIES_ACTION_ON:
                continue
            weight = EDGE_WEIGHTS.get(e.edge_type.value, 1.5)
            # Keep minimum-weight edge if multiple edge types connect same pair, or store list
            if g.has_edge(e.source_external_id, e.target_external_id):
                existing_edges = g[e.source_external_id][e.target_external_id]["contracts"]
                existing_edges.append(e)
                if weight < g[e.source_external_id][e.target_external_id]["weight"]:
                    g[e.source_external_id][e.target_external_id]["weight"] = weight
            else:
                g.add_edge(
                    e.source_external_id,
                    e.target_external_id,
                    weight=weight,
                    contracts=[e],
                )
        return g

    def find_paths(
        self,
        g: nx.DiGraph,
        entry_ids: list[str],
        target_ids: list[str],
    ) -> list[list[str]]:
        discovered: list[list[str]] = []
        seen_tuples: set[tuple[str, ...]] = set()
        for src in entry_ids:
            if src not in g:
                continue
            # Fast reachability prune via BFS
            reachable = nx.single_source_shortest_path_length(g, src, cutoff=self.max_depth)
            for dst in target_ids:
                if dst == src or dst not in reachable:
                    continue
                try:
                    gen = nx.shortest_simple_paths(g, src, dst, weight="weight")
                    for path in islice(gen, self.k_per_pair):
                        if len(discovered) >= self.max_paths_total:
                            return discovered
                        if len(path) - 1 > self.max_depth:
                            continue
                        t = tuple(path)
                        if t not in seen_tuples:
                            seen_tuples.add(t)
                            discovered.append(path)
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    continue
        return discovered


class ExposureAnalysisService:
    """Computes blast radius and chokepoint nodes across discovered attack paths."""

    def analyze_chokepoints(self, paths: list[ComputedAttackPath]) -> list[dict[str, Any]]:
        freq: dict[str, int] = {}
        for p in paths:
            # Intermediate nodes (and non-internet entry) are chokepoint candidates
            for nid in p.node_external_ids[1:-1]:
                freq[nid] = freq.get(nid, 0) + 1
        ranked = sorted(freq.items(), key=lambda kv: kv[1], reverse=True)
        return [{"node_external_id": k, "paths_traversed": v} for k, v in ranked[:10]]


class AttackPathEngine:
    """End-to-end Attack Path Engine combining traversal, validation, and deterministic scoring."""

    def __init__(self, max_depth: int = 6, k_per_pair: int = 3, max_paths_total: int = 200):
        self.traversal = GraphTraversalService(max_depth=max_depth, k_per_pair=k_per_pair, max_paths_total=max_paths_total)
        self.validator = PathValidationService()
        self.scorer = AttackPathScoringService()
        self.critical_discovery = CriticalAssetDiscovery()
        self.exposure_analysis = ExposureAnalysisService()

    def compute(
        self,
        nodes: list[GraphNodeContract],
        edges: list[GraphEdgeContract],
    ) -> tuple[list[ComputedCriticalAsset], list[ComputedAttackPath], list[dict[str, Any]]]:
        node_map = {n.external_id: n for n in nodes}
        critical_assets = self.critical_discovery.identify(nodes, edges)

        entry_ids = [
            n.external_id
            for n in nodes
            if n.node_type.value in ENTRY_NODE_TYPES or n.is_internet_exposed
        ]
        target_ids = [c.external_id for c in critical_assets]

        g = self.traversal.build_nx_graph(nodes, edges)
        raw_paths = self.traversal.find_paths(g, entry_ids, target_ids)

        computed_paths: list[ComputedAttackPath] = []
        for node_seq in raw_paths:
            edge_seq: list[GraphEdgeContract] = []
            for idx in range(len(node_seq) - 1):
                contracts: list[GraphEdgeContract] = g[node_seq[idx]][node_seq[idx + 1]]["contracts"]
                # Pick highest-confidence / lowest-weight contract
                chosen = sorted(contracts, key=lambda c: (-c.confidence, c.edge_type.value))[0]
                edge_seq.append(chosen)

            is_valid, notes = self.validator.validate(node_seq, edge_seq, node_map)
            if not is_valid:
                continue

            entry_node = node_map[node_seq[0]]
            target_node = node_map[node_seq[-1]]
            score, sev, factors = self.scorer.score(
                entry_node=entry_node,
                target_node=target_node,
                edges=edge_seq,
            )

            prov_summary: dict[str, int] = {}
            for e in edge_seq:
                prov_summary[e.provenance.value] = prov_summary.get(e.provenance.value, 0) + 1

            raw_sig = "->".join(
                f"{node_seq[i]}[{edge_seq[i].edge_type.value}]" for i in range(len(edge_seq))
            ) + f"->{node_seq[-1]}"
            path_hash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()[:40]

            computed_paths.append(
                ComputedAttackPath(
                    path_hash=path_hash,
                    entry_external_id=entry_node.external_id,
                    target_external_id=target_node.external_id,
                    entry_type=entry_node.node_type.value,
                    target_asset_type=target_node.node_type.value,
                    node_external_ids=node_seq,
                    edges=edge_seq,
                    hop_count=len(edge_seq),
                    risk_score=score,
                    severity=sev,
                    scoring_version=PATH_SCORING_VERSION,
                    contributing_factors=factors,
                    is_validated=is_valid,
                    validation_notes=notes,
                    provenance_summary=prov_summary,
                )
            )

        computed_paths.sort(key=lambda p: (-p.risk_score, p.hop_count, p.path_hash))
        chokepoints = self.exposure_analysis.analyze_chokepoints(computed_paths)
        return critical_assets, computed_paths, chokepoints
