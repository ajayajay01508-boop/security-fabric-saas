import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  MiniMap,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  AlertTriangle,
  Database,
  GitBranch,
  KeyRound,
  Network,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  UserCheck,
} from "lucide-react";
import clsx from "clsx";
import { attackGraphApi } from "../lib/api";

type TabId = "overview" | "graph" | "paths" | "identities" | "assets";

const SEV_BADGE: Record<string, string> = {
  critical: "bg-red-500/20 text-red-300 border-red-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-yellow-500/20 text-yellow-300 border-yellow-500/40",
  low: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

function nodeColor(n: any): string {
  if (n.node_type === "internet_cidr" || n.node_type === "external_principal") return "#ec4899";
  if (n.is_crown_jewel) return "#f59e0b";
  if (n.is_privileged) return "#ef4444";
  if (n.is_internet_exposed) return "#f97316";
  if (String(n.node_type).startsWith("iam_")) return "#8b5cf6";
  return "#38bdf8";
}

export function AttackGraphPage() {
  const qc = useQueryClient();
  const [tab, setTab] = useState<TabId>("overview");
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<any | null>(null);
  const [nodeSearch, setNodeSearch] = useState("");
  const [provFilter, setProvFilter] = useState("all");

  const overviewQ = useQuery({
    queryKey: ["attack-graph", "overview"],
    queryFn: async () => (await attackGraphApi.overview()).data,
  });

  const nodesQ = useQuery({
    queryKey: ["attack-graph", "nodes"],
    queryFn: async () => (await attackGraphApi.nodes({ limit: 150 })).data,
  });

  const edgesQ = useQuery({
    queryKey: ["attack-graph", "edges"],
    queryFn: async () => (await attackGraphApi.edges({ limit: 300 })).data,
  });

  const pathsQ = useQuery({
    queryKey: ["attack-graph", "paths"],
    queryFn: async () => (await attackGraphApi.paths({ limit: 50 })).data,
  });

  const identitiesQ = useQuery({
    queryKey: ["attack-graph", "identities"],
    queryFn: async () => (await attackGraphApi.identities()).data,
    enabled: tab === "identities",
  });

  const assetsQ = useQuery({
    queryKey: ["attack-graph", "assets"],
    queryFn: async () => (await attackGraphApi.criticalAssets()).data,
    enabled: tab === "assets",
  });

  const pathDetailQ = useQuery({
    queryKey: ["attack-graph", "path-detail", selectedPathId],
    queryFn: async () => (await attackGraphApi.pathDetail(selectedPathId!)).data,
    enabled: Boolean(selectedPathId),
  });

  const ingestMut = useMutation({
    mutationFn: () => attackGraphApi.ingest({ mode: "synthetic_fixture" }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["attack-graph"] });
    },
  });

  const explainMut = useMutation({
    mutationFn: (pathId: string) => attackGraphApi.explainPath(pathId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["attack-graph", "path-detail", selectedPathId] });
    },
  });

  const flowElements = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    const rawNodes: any[] = (nodesQ.data?.items || []).filter(
      (n: any) => !q || String(n.label).toLowerCase().includes(q) || String(n.external_id).toLowerCase().includes(q) || String(n.node_type).toLowerCase().includes(q)
    );
    const rawEdges: any[] = (edgesQ.data?.items || []).filter(
      (e: any) => provFilter === "all" || e.provenance === provFilter
    );
    const highlightedNodeIds = new Set<string>(
      (pathDetailQ.data?.path?.steps || []).map((st: any) => st.node_id)
    );

    // Deterministic layered layout by role (entry -> network/compute -> iam -> crown_jewel)
    const bucketX = (n: any) => {
      if (n.node_type === "internet_cidr" || n.node_type === "external_principal") return 0;
      if (["load_balancer", "security_group", "ec2_instance", "vpc", "subnet"].includes(n.node_type)) return 300;
      if (String(n.node_type).startsWith("iam_") || n.node_type === "service_principal") return 620;
      return 940;
    };
    const rowCounters: Record<number, number> = {};

    const rfNodes: Node[] = rawNodes.map((n) => {
      const x = bucketX(n);
      const row = rowCounters[x] || 0;
      rowCounters[x] = row + 1;
      const color = nodeColor(n);
      return {
        id: n.id,
        position: { x, y: 40 + row * 92 },
        data: {
          label: (
            <div className="text-left">
              <div className="text-[10px] font-mono uppercase tracking-wider opacity-75" style={{ color }}>
                {n.node_type}
              </div>
              <div className="text-xs font-semibold text-white truncate max-w-[170px]">{n.label}</div>
              <div className="flex gap-1 mt-1 flex-wrap">
                {n.is_internet_exposed && (
                  <span className="text-[9px] px-1 rounded bg-pink-500/20 text-pink-300">EXPOSED</span>
                )}
                {n.is_privileged && (
                  <span className="text-[9px] px-1 rounded bg-red-500/20 text-red-300">PRIVILEGED</span>
                )}
                {n.is_crown_jewel && (
                  <span className="text-[9px] px-1 rounded bg-amber-500/20 text-amber-300">CROWN JEWEL</span>
                )}
              </div>
            </div>
          ),
          raw: n,
        },
        style: {
          background: "#111827",
          border: highlightedNodeIds.has(n.id) ? '2.5px solid #a855f7' : `1.5px solid ${color}`,
          opacity: highlightedNodeIds.size > 0 && !highlightedNodeIds.has(n.id) ? 0.35 : 1,
          borderRadius: 8,
          padding: 8,
          width: 200,
        },
      };
    });

    const nodeIds = new Set(rfNodes.map((n) => n.id));
    const rfEdges: Edge[] = rawEdges
      .filter((e) => nodeIds.has(e.source_node_id) && nodeIds.has(e.target_node_id))
      .map((e) => {
        const inferred = e.provenance === "inferred_potential" || e.provenance === "analyst_hypothesis";
        return {
          id: e.id,
          source: e.source_node_id,
          target: e.target_node_id,
          label: e.edge_type,
          animated: inferred,
          markerEnd: { type: MarkerType.ArrowClosed, color: inferred ? "#f59e0b" : "#34d399" },
          style: {
            stroke: inferred ? "#f59e0b" : "#34d399",
            strokeWidth: 1.6,
            strokeDasharray: inferred ? "5 4" : undefined,
          },
          labelStyle: { fill: "#9ca3af", fontSize: 10 },
          labelBgStyle: { fill: "#0b0f19", fillOpacity: 0.85 },
        };
      });

    return { rfNodes, rfEdges };
  }, [nodesQ.data, edgesQ.data, nodeSearch, provFilter, pathDetailQ.data]);

  const ov = overviewQ.data;
  const sev = ov?.severity_breakdown || { critical: 0, high: 0, medium: 0, low: 0 };

  return (
    <div className="p-6 space-y-6 text-fabric-text">
      {/* Header & Top Severity Pills */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-display font-bold text-white flex items-center gap-2">
            <Network className="w-5 h-5 text-fabric-accent" />
            Zeus Attack Graph Intelligence
          </h1>
          <p className="text-xs text-fabric-dim mt-1">
            Evidence-backed cloud exposure paths, IAM privilege chains, and MITRE ATT&CK STIX 2.1 mapping
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <span className="px-2.5 py-1 rounded text-xs font-mono border bg-red-500/15 text-red-300 border-red-500/40">
            C {sev.critical}
          </span>
          <span className="px-2.5 py-1 rounded text-xs font-mono border bg-orange-500/15 text-orange-300 border-orange-500/40">
            H {sev.high}
          </span>
          <span className="px-2.5 py-1 rounded text-xs font-mono border bg-yellow-500/15 text-yellow-300 border-yellow-500/40">
            M {sev.medium}
          </span>
          <span className="px-2.5 py-1 rounded text-xs font-mono border bg-emerald-500/15 text-emerald-300 border-emerald-500/40">
            L {sev.low}
          </span>
          <button
            onClick={() => ingestMut.mutate()}
            disabled={ingestMut.isPending}
            className="ml-2 flex items-center gap-1.5 px-3 py-1.5 rounded bg-fabric-accent text-black font-medium text-xs hover:opacity-90 disabled:opacity-50"
          >
            <RefreshCw className={clsx("w-3.5 h-3.5", ingestMut.isPending && "animate-spin")} />
            {ingestMut.isPending ? "Building Graph..." : "Run Demo Discovery"}
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex gap-2 border-b border-fabric-border pb-2 overflow-x-auto">
        {(
          [
            ["overview", "Overview", ShieldAlert],
            ["graph", "Graph Explorer", Network],
            ["paths", "Attack Paths", GitBranch],
            ["identities", "Identity Intelligence", UserCheck],
            ["assets", "Critical Assets", Database],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={clsx(
              "flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors",
              tab === id ? "bg-fabric-muted text-white" : "text-fabric-dim hover:text-white"
            )}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* Empty State */}
      {!overviewQ.isLoading && !ov?.has_data && (
        <div className="bg-fabric-surface border border-fabric-border rounded-lg p-8 text-center space-y-3">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <h2 className="text-sm font-semibold text-white">No Attack Graph Snapshot Yet</h2>
          <p className="text-xs text-fabric-dim max-w-md mx-auto">
            Connect an AWS account in Cloud AWS or run the clearly-labelled synthetic fixture discovery to build your
            first versioned Attack Graph snapshot.
          </p>
        </div>
      )}

      {/* Overview Tab */}
      {tab === "overview" && ov?.has_data && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            {[
              ["Snapshot", `v${ov.snapshot.snapshot_version} (${ov.snapshot.source_mode})`],
              ["Graph Nodes", ov.snapshot.node_count],
              ["Active Edges", ov.snapshot.edge_count],
              ["Critical Assets", ov.snapshot.critical_asset_count],
              ["Attack Paths", ov.snapshot.attack_path_count],
            ].map(([k, v]) => (
              <div key={String(k)} className="bg-fabric-surface border border-fabric-border rounded-lg p-3">
                <div className="text-[11px] font-mono text-fabric-dim uppercase">{k}</div>
                <div className="text-lg font-bold text-white mt-1 truncate">{v}</div>
              </div>
            ))}
          </div>

          <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4">
            <h3 className="text-xs font-mono uppercase text-fabric-dim mb-3">Top Chokepoints</h3>
            {ov.chokepoints?.length ? (
              <div className="space-y-2">
                {ov.chokepoints.map((cp: any) => (
                  <div
                    key={cp.node_external_id}
                    className="flex items-center justify-between text-xs bg-fabric-bg/60 px-3 py-2 rounded border border-fabric-border"
                  >
                    <span className="font-mono text-white truncate">{cp.node_external_id}</span>
                    <span className="text-fabric-accent font-mono">{cp.paths_traversed} paths</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-fabric-dim">No intermediate chokepoints identified in this snapshot.</p>
            )}
          </div>
        </div>
      )}

      {/* Interactive React Flow Graph Explorer */}
      {tab === "graph" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2 items-center">
            <input
              type="text"
              value={nodeSearch}
              onChange={(e) => setNodeSearch(e.target.value)}
              placeholder="Search nodes by label, ARN, or type..."
              aria-label="Search graph nodes"
              className="px-3 py-1.5 rounded bg-fabric-surface border border-fabric-border text-xs text-white w-64"
            />
            <select
              value={provFilter}
              onChange={(e) => setProvFilter(e.target.value)}
              aria-label="Filter edge provenance"
              className="px-2.5 py-1.5 rounded bg-fabric-surface border border-fabric-border text-xs text-white"
            >
              <option value="all">All Provenance</option>
              <option value="observed">Observed</option>
              <option value="provider_reported">Provider Reported</option>
              <option value="policy_derived">Policy Derived</option>
              <option value="inferred_potential">Inferred Potential</option>
            </select>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
          <div className="lg:col-span-3 h-[560px] bg-[#0b0f19] border border-fabric-border rounded-lg overflow-hidden">
            <ReactFlow
              nodes={flowElements.rfNodes}
              edges={flowElements.rfEdges}
              fitView
              onNodeClick={(_, node) => setSelectedNode(node.data?.raw || null)}
            >
              <Background color="#1f2937" gap={20} />
              <Controls />
              <MiniMap nodeColor="#38bdf8" maskColor="rgba(11,15,25,0.75)" />
            </ReactFlow>
          </div>
          <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
            <h3 className="text-xs font-mono uppercase text-fabric-dim">Node Inspector</h3>
            {selectedNode ? (
              <div className="space-y-2 text-xs">
                <div className="font-semibold text-white">{selectedNode.label}</div>
                <div className="font-mono text-[11px] text-fabric-dim break-all">{selectedNode.external_id}</div>
                <div className="text-fabric-dim">Type: {selectedNode.node_type}</div>
                <div className="text-fabric-dim">Provenance: {selectedNode.provenance}</div>
                <div className="text-fabric-dim">Risk Tier: {selectedNode.risk_tier}</div>
                <pre className="text-[10px] bg-fabric-bg p-2 rounded overflow-auto max-h-60 border border-fabric-border">
                  {JSON.stringify(selectedNode.properties, null, 2)}
                </pre>
              </div>
            ) : (
              <p className="text-xs text-fabric-dim">Click any node in the graph to inspect its metadata and provenance.</p>
            )}
          </div>
        </div>
        </div>
      )}

      {/* Attack Path Explorer + Gemini Explanation */}
      {tab === "paths" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="space-y-2">
            {(pathsQ.data?.items || []).map((p: any) => (
              <button
                key={p.id}
                onClick={() => setSelectedPathId(p.id)}
                className={clsx(
                  "w-full text-left p-3 rounded-lg border transition-colors",
                  selectedPathId === p.id
                    ? "bg-fabric-muted border-fabric-accent"
                    : "bg-fabric-surface border-fabric-border hover:border-fabric-dim"
                )}
              >
                <div className="flex items-center justify-between">
                  <span className={clsx("px-2 py-0.5 rounded text-[10px] font-mono uppercase border", SEV_BADGE[p.severity] || SEV_BADGE.low)}>
                    {p.severity} · {p.risk_score}
                  </span>
                  <span className="text-xs font-mono text-fabric-dim">{p.hop_count} hops</span>
                </div>
                <div className="text-xs text-white font-medium mt-2">
                  {p.entry_type} → {p.target_asset_type}
                </div>
                <div className="text-[11px] text-fabric-dim font-mono truncate mt-1">
                  {p.steps.map((s: any) => s.label).join(" → ")}
                </div>
              </button>
            ))}
          </div>

          <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-4">
            {selectedPathId && pathDetailQ.data ? (
              <>
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">Path Evidence & MITRE Mapping</h3>
                  <button
                    onClick={() => explainMut.mutate(selectedPathId)}
                    disabled={explainMut.isPending}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-purple-600/80 hover:bg-purple-600 text-white text-xs"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {explainMut.isPending ? "Explaining..." : "Explain with Gemini"}
                  </button>
                </div>

                <div className="space-y-1.5">
                  {pathDetailQ.data.path.steps.map((s: any) => (
                    <div key={s.position} className="text-xs bg-fabric-bg p-2 rounded border border-fabric-border">
                      <span className="font-mono text-fabric-accent">#{s.position + 1}</span>{" "}
                      <span className="text-white font-medium">{s.label}</span>{" "}
                      <span className="text-fabric-dim">({s.node_type})</span>
                      {s.edge_type && (
                        <div className="text-[11px] text-emerald-300 font-mono mt-0.5">
                          ↳ {s.edge_type} [{s.provenance}] · {s.evidence_ref}
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                <div>
                  <h4 className="text-xs font-mono uppercase text-fabric-dim mb-2">MITRE ATT&CK STIX 2.1</h4>
                  <div className="flex flex-wrap gap-1.5">
                    {(pathDetailQ.data.mitre_mappings || []).map((m: any, idx: number) => (
                      <span
                        key={`${m.technique_id}-${idx}`}
                        className="text-[11px] px-2 py-1 rounded bg-fabric-bg border border-fabric-border text-white"
                      >
                        <strong className="text-fabric-accent">{m.technique_id}</strong> {m.technique_name} ({m.mapping_kind})
                      </span>
                    ))}
                  </div>
                </div>

                {pathDetailQ.data.gemini_explanation ? (
                  <div className="bg-purple-950/30 border border-purple-500/30 rounded p-3 space-y-2 text-xs">
                    <div className="font-semibold text-purple-200">
                      Gemini Explanation ({pathDetailQ.data.gemini_model_id})
                    </div>
                    <p className="text-fabric-text">{pathDetailQ.data.gemini_explanation.summary}</p>
                    <div className="text-purple-300 font-medium">
                      Chokepoint: {pathDetailQ.data.gemini_explanation.chokepoint_recommendation}
                    </div>
                  </div>
                ) : (
                  <div className="text-xs text-fabric-dim">
                    Gemini status: <span className="font-mono">{pathDetailQ.data.gemini_status}</span>
                  </div>
                )}
              </>
            ) : (
              <p className="text-xs text-fabric-dim">Select an attack path on the left to inspect steps, MITRE mappings, and Gemini explanation.</p>
            )}
          </div>
        </div>
      )}

      {/* Identity Intelligence */}
      {tab === "identities" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-2">
            <h3 className="text-xs font-mono uppercase text-fabric-dim">IAM Principals</h3>
            {(identitiesQ.data?.identities || []).map((idn: any) => (
              <div key={idn.id} className="p-2.5 rounded bg-fabric-bg border border-fabric-border text-xs flex justify-between">
                <div>
                  <div className="font-medium text-white">{idn.label}</div>
                  <div className="font-mono text-[10px] text-fabric-dim">{idn.node_type}</div>
                </div>
                {idn.is_privileged && (
                  <span className="px-2 py-0.5 h-fit rounded text-[10px] bg-red-500/20 text-red-300">PRIVILEGED</span>
                )}
              </div>
            ))}
          </div>
          <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-2">
            <h3 className="text-xs font-mono uppercase text-fabric-dim">Trust & Escalation Edges</h3>
            {(identitiesQ.data?.trust_and_escalation_edges || []).map((e: any) => (
              <div key={e.id} className="p-2.5 rounded bg-fabric-bg border border-fabric-border text-xs">
                <div className="font-mono text-amber-300">{e.edge_type}</div>
                <div className="text-[11px] text-fabric-dim mt-1">
                  Provenance: {e.provenance} · Confidence: {e.confidence}
                </div>
                <div className="text-[10px] font-mono text-fabric-dim truncate">{e.evidence_ref}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Critical Assets */}
      {tab === "assets" && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {(assetsQ.data?.items || []).map((a: any) => (
            <div key={a.id} className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono text-amber-300 uppercase flex items-center gap-1">
                  <KeyRound className="w-3.5 h-3.5" /> {a.criticality_tier}
                </span>
                <span className="text-[11px] font-mono text-fabric-dim">{a.asset_type}</span>
              </div>
              <div className="text-sm font-semibold text-white truncate">{a.label}</div>
              <div className="text-xs text-fabric-dim">{a.reason}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
