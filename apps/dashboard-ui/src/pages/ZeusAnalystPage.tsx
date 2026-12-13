import { FormEvent, useCallback, useEffect, useState } from 'react'
import {
  BrainCircuit,
  Sparkles,
  ShieldAlert,
  BookOpen,
  Send,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Lock,
} from 'lucide-react'
import clsx from 'clsx'
import {
  cloudApi,
  zeusApi,
  type CloudFinding,
  type KnowledgeSource,
  type ZeusAnalysisBundle,
} from '../lib/api'

const STATUS_STYLE: Record<string, string> = {
  completed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  partial: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  unavailable: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  pending: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  failed: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  human_review_required: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
}

const QUICK_PROMPTS = [
  'Explain this finding',
  'Investigate related events',
  'Summarize this incident',
  'Explain security posture',
  'Show evidence for a conclusion',
  'Recommend next steps',
]

export function ZeusAnalystPage() {
  const [findings, setFindings] = useState<CloudFinding[]>([])
  const [selectedFindingId, setSelectedFindingId] = useState<string>('')
  const [analysis, setAnalysis] = useState<ZeusAnalysisBundle | null>(null)
  const [health, setHealth] = useState<Record<string, unknown> | null>(null)
  const [knowledge, setKnowledge] = useState<KnowledgeSource[]>([])

  const [question, setQuestion] = useState('')
  const [chatReply, setChatReply] = useState<{
    answer: string
    status: string
    evidence_references: Array<{ source_type: string; source_id: string; excerpt: string }>
  } | null>(null)

  const [docTitle, setDocTitle] = useState('')
  const [docRef, setDocRef] = useState('')
  const [docContent, setDocContent] = useState('')

  const [loadingAnalysis, setLoadingAnalysis] = useState(false)
  const [runningAnalyze, setRunningAnalyze] = useState(false)
  const [askingZeus, setAskingZeus] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const selectedFinding = findings.find((f) => f.id === selectedFindingId) || null

  const loadInitial = useCallback(async () => {
    try {
      const [fRes, hRes, kRes] = await Promise.all([
        cloudApi.listFindings({ limit: 50 }),
        zeusApi.health(),
        zeusApi.listKnowledge(),
      ])
      const fList = fRes.data || []
      setFindings(fList)
      if (fList.length > 0 && !selectedFindingId) {
        setSelectedFindingId(fList[0].id)
      }
      setHealth(hRes.data || null)
      setKnowledge(kRes.data || [])
    } catch {
      setErrorMsg('Failed to connect to Zeus Intelligence API.')
    }
  }, [selectedFindingId])

  const loadAnalysis = useCallback(async (findingId: string) => {
    if (!findingId) return
    setLoadingAnalysis(true)
    setErrorMsg(null)
    try {
      const res = await zeusApi.getFindingAnalysis(findingId)
      setAnalysis(res.data)
    } catch {
      setAnalysis(null)
    } finally {
      setLoadingAnalysis(false)
    }
  }, [])

  useEffect(() => {
    loadInitial()
  }, [loadInitial])

  useEffect(() => {
    if (selectedFindingId) {
      loadAnalysis(selectedFindingId)
    }
  }, [selectedFindingId, loadAnalysis])

  async function handleRunInvestigation() {
    if (!selectedFindingId) return
    setRunningAnalyze(true)
    setErrorMsg(null)
    try {
      const res = await zeusApi.analyzeFinding(selectedFindingId)
      setAnalysis(res.data)
      await loadAnalysis(selectedFindingId)
    } catch {
      setErrorMsg('Investigation failed or API disconnected.')
    } finally {
      setRunningAnalyze(false)
    }
  }

  async function handleAskZeus(promptText?: string) {
    const q = (promptText ?? question).trim()
    if (!q) return
    setAskingZeus(true)
    setErrorMsg(null)
    try {
      const res = await zeusApi.query({
        question: q,
        finding_id: selectedFindingId || undefined,
      })
      setChatReply(res.data)
      if (!promptText) setQuestion('')
    } catch {
      setErrorMsg('Zeus analyst query failed.')
    } finally {
      setAskingZeus(false)
    }
  }

  async function handleAddKnowledge(e: FormEvent) {
    e.preventDefault()
    setErrorMsg(null)
    try {
      await zeusApi.addKnowledge({
        title: docTitle.trim(),
        source_type: 'runbook',
        source_reference: docRef.trim(),
        content: docContent.trim(),
      })
      setDocTitle('')
      setDocRef('')
      setDocContent('')
      const kRes = await zeusApi.listKnowledge()
      setKnowledge(kRes.data || [])
    } catch {
      setErrorMsg('Failed to ingest tenant knowledge document.')
    }
  }

  const inv = analysis?.investigation
  const payload = inv?.structured_payload || {}
  const risk = analysis?.risk_assessment
  const cls = analysis?.classification
  const anom = analysis?.anomaly

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header & Model Health */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <BrainCircuit className="w-6 h-6 text-fabric-accent" />
            <h1 className="text-xl font-display font-bold text-white">Zeus AI Security Analyst</h1>
          </div>
          <p className="text-xs text-fabric-dim mt-1">
            Gemini 4 Hydrogen reasoning, BERT classification, IsolationForest anomalies, tenant-isolated RAG, and deterministic risk scoring.
          </p>
        </div>
        {health && (
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="px-2.5 py-1 rounded border border-fabric-border bg-fabric-surface text-fabric-text">
              GEMINI: {(health.gemini as { available?: boolean })?.available ? 'READY' : 'UNAVAILABLE'}
            </span>
            <span className="px-2.5 py-1 rounded border border-fabric-border bg-fabric-surface text-fabric-text">
              BERT: {(health.bert as { ready?: boolean })?.ready ? 'READY' : 'UNAVAILABLE'}
            </span>
            <span className="px-2.5 py-1 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
              ANOMALY: READY
            </span>
          </div>
        )}
      </div>

      {errorMsg && (
        <div className="p-3 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Finding Selector + Action Bar */}
      <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex-1 min-w-[260px]">
          <label className="block text-xs text-fabric-dim mb-1">Select Real Cloud Finding (OCSF 1.9.0)</label>
          <select
            aria-label="Select cloud finding"
            value={selectedFindingId}
            onChange={(e) => setSelectedFindingId(e.target.value)}
            className="w-full px-3 py-2 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
          >
            {findings.length === 0 ? (
              <option value="">No cloud findings ingested yet (sync AWS on /cloud)</option>
            ) : (
              findings.map((f) => (
                <option key={f.id} value={f.id}>
                  [{f.severity.toUpperCase()}] {f.provider_service} — {f.title} ({f.region})
                </option>
              ))
            )}
          </select>
        </div>
        <button
          type="button"
          disabled={!selectedFindingId || runningAnalyze}
          onClick={handleRunInvestigation}
          className="px-4 py-2 rounded bg-fabric-accent hover:bg-fabric-accent/90 text-white text-xs font-semibold flex items-center gap-2 disabled:opacity-50"
        >
          <Sparkles className={clsx('w-4 h-4', runningAnalyze && 'animate-spin')} />
          {runningAnalyze ? 'Investigating...' : 'Run Zeus Investigation'}
        </button>
      </div>

      {/* Main Investigation Grid */}
      {loadingAnalysis ? (
        <div className="p-8 text-center text-xs font-mono text-fabric-dim">
          Loading investigation state...
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left 2 columns: Overview, BERT, Anomaly, Risk, Facts/Hypotheses, Actions */}
          <div className="lg:col-span-2 space-y-6">
            {/* A. Investigation Overview & K. State */}
            <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-white">Investigation Overview</h2>
                <span
                  className={clsx(
                    'px-2.5 py-0.5 rounded border text-[11px] font-mono uppercase',
                    STATUS_STYLE[inv?.status || 'pending'] || STATUS_STYLE.pending
                  )}
                >
                  {inv?.status || 'pending'}
                </span>
              </div>
              <p className="text-xs text-fabric-text leading-relaxed">
                {inv?.summary ||
                  (selectedFinding
                    ? `No investigation run yet for "${selectedFinding.title}". Click "Run Zeus Investigation" to analyze.`
                    : 'Ingest an AWS finding on /cloud to begin.')}
              </p>
              {inv && (
                <div className="flex flex-wrap gap-4 text-[11px] font-mono text-fabric-dim pt-1">
                  <span className="flex items-center gap-1">
                    <Clock className="w-3.5 h-3.5" />
                    Correlation: {inv.correlation_id.slice(0, 12)}…
                  </span>
                  <span>
                    Model: {inv.model_metadata?.model_id || 'n/a'} ({inv.model_metadata?.status || 'n/a'})
                  </span>
                  <span>
                    Confidence: {Math.round((inv.confidence_metadata?.overall_confidence || 0) * 100)}%
                  </span>
                </div>
              )}
            </div>

            {/* C. BERT + D. Anomaly + F. Deterministic Risk */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-1.5">
                <p className="text-[11px] font-mono text-fabric-dim uppercase">BERT Classification</p>
                <p className="text-sm font-semibold text-white">{cls?.label || 'Not classified'}</p>
                <p className="text-xs font-mono text-emerald-300">
                  {cls ? `${Math.round(cls.calibrated_probability * 100)}% (${cls.status})` : '—'}
                </p>
                <p className="text-[10px] font-mono text-fabric-dim truncate">
                  {cls?.model_name}@{cls?.model_version}
                </p>
                {cls?.error_message && (
                  <p className="text-[10px] text-amber-300 font-mono">{cls.error_message}</p>
                )}
              </div>

              <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-1.5">
                <p className="text-[11px] font-mono text-fabric-dim uppercase">Behavioral Anomaly</p>
                <p className="text-sm font-semibold text-white">
                  {anom ? `${anom.anomaly_score.toFixed(2)} / 1.00` : 'Not scored'}
                </p>
                <p
                  className={clsx(
                    'text-xs font-mono',
                    anom?.is_anomalous ? 'text-rose-300' : 'text-emerald-300'
                  )}
                >
                  {anom ? (anom.is_anomalous ? 'ANOMALOUS SIGNAL' : 'WITHIN BASELINE') : '—'}
                </p>
                <p className="text-[10px] font-mono text-fabric-dim truncate">
                  {anom?.detected_signals?.join(', ') || 'No deviation signals'}
                </p>
              </div>

              <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-1.5">
                <p className="text-[11px] font-mono text-fabric-dim uppercase">Deterministic Risk</p>
                <p className="text-sm font-semibold text-white">
                  {risk ? `${risk.score} / 100 (${risk.severity.toUpperCase()})` : 'Not scored'}
                </p>
                <p className="text-xs font-mono text-sky-300">{risk?.scoring_version || '—'}</p>
                <p className="text-[10px] text-fabric-dim">
                  Calculated independently of Gemini reasoning.
                </p>
              </div>
            </div>

            {/* Risk Breakdown Table */}
            {risk && risk.contributing_factors.length > 0 && (
              <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-2">
                <h3 className="text-xs font-semibold text-white uppercase font-mono">
                  Deterministic Risk Factor Breakdown
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-fabric-border text-fabric-dim font-mono">
                        <th className="py-1.5 pr-3">Factor</th>
                        <th className="py-1.5 pr-3">Input</th>
                        <th className="py-1.5 text-right">Contribution</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-fabric-border/50">
                      {risk.contributing_factors.map((cf) => (
                        <tr key={cf.factor} className="text-fabric-text">
                          <td className="py-1.5 pr-3 font-mono">{cf.factor}</td>
                          <td className="py-1.5 pr-3 font-mono text-fabric-dim">{String(cf.raw_value)}</td>
                          <td className="py-1.5 text-right font-mono text-white">+{cf.contribution}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* E. Facts, Hypotheses & J. Recommended Actions */}
            {inv && (
              <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-4">
                <div>
                  <h3 className="text-xs font-mono text-emerald-300 uppercase mb-2">
                    Observed Facts (Evidence-Grounded)
                  </h3>
                  <ul className="space-y-1.5 text-xs text-fabric-text">
                    {(payload.observed_facts || []).map((f, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 mt-0.5 flex-shrink-0" />
                        <span>
                          {f.statement}{' '}
                          <span className="font-mono text-[10px] text-fabric-dim">[{f.evidence_ref}]</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>

                {(payload.hypotheses || []).length > 0 && (
                  <div>
                    <h3 className="text-xs font-mono text-amber-300 uppercase mb-2">
                      Hypotheses (Require Validation)
                    </h3>
                    <ul className="space-y-1.5 text-xs text-fabric-text">
                      {payload.hypotheses!.map((h, i) => (
                        <li key={i} className="p-2 rounded bg-fabric-bg border border-fabric-border">
                          <p>{h.statement}</p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {(payload.recommended_actions || []).length > 0 && (
                  <div>
                    <h3 className="text-xs font-mono text-sky-300 uppercase mb-2 flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5" />
                      Recommended Actions (Approval-Gated Only)
                    </h3>
                    <div className="space-y-2">
                      {payload.recommended_actions!.map((act, i) => (
                        <div key={i} className="p-2.5 rounded bg-fabric-bg border border-fabric-border text-xs">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-white">{act.title}</span>
                            <span className="font-mono text-[10px] text-amber-300 uppercase">
                              {act.category} · {act.priority}
                            </span>
                          </div>
                          <p className="text-fabric-dim mt-1">{act.rationale}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Right column: Evidence, Conversational Zeus Analyst, Knowledge Sources */}
          <div className="space-y-6">
            {/* Conversational Zeus Analyst */}
            <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <ShieldAlert className="w-4 h-4 text-fabric-accent" />
                <span>Ask Zeus Analyst (Read-Only)</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {QUICK_PROMPTS.map((qp) => (
                  <button
                    key={qp}
                    type="button"
                    disabled={askingZeus}
                    onClick={() => handleAskZeus(qp)}
                    className="px-2 py-1 rounded bg-fabric-bg border border-fabric-border text-[11px] text-fabric-text hover:border-fabric-accent"
                  >
                    {qp}
                  </button>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder="Ask about evidence, posture, or next steps..."
                  className="flex-1 px-3 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
                />
                <button
                  type="button"
                  disabled={askingZeus}
                  onClick={() => handleAskZeus()}
                  className="px-3 py-1.5 rounded bg-fabric-accent text-white text-xs flex items-center gap-1 disabled:opacity-50"
                >
                  <Send className="w-3.5 h-3.5" />
                </button>
              </div>
              {chatReply && (
                <div className="p-3 rounded bg-fabric-bg border border-fabric-border space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[10px] text-fabric-dim uppercase">
                      Status: {chatReply.status}
                    </span>
                  </div>
                  <p className="text-fabric-text leading-relaxed">{chatReply.answer}</p>
                  {chatReply.evidence_references?.length > 0 && (
                    <div className="pt-1 border-t border-fabric-border/60">
                      <p className="font-mono text-[10px] text-fabric-dim mb-1">EVIDENCE CITED:</p>
                      {chatReply.evidence_references.map((er, idx) => (
                        <p key={idx} className="text-[11px] font-mono text-emerald-300 truncate">
                          [{er.source_type}] {er.source_id}
                        </p>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* G. Evidence References & Related Findings */}
            <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-2">
              <h3 className="text-xs font-semibold text-white uppercase font-mono flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-fabric-accent" />
                Evidence &amp; Related Findings
              </h3>
              {(analysis?.evidence || []).length === 0 ? (
                <p className="text-xs text-fabric-dim">No linked evidence yet.</p>
              ) : (
                <div className="space-y-2">
                  {analysis!.evidence!.map((ev) => (
                    <div key={ev.id} className="p-2 rounded bg-fabric-bg border border-fabric-border text-xs">
                      <p className="font-mono text-[10px] text-emerald-300">
                        {ev.source_type} · {ev.source_reference}
                      </p>
                      <p className="text-fabric-text mt-0.5 line-clamp-2">{ev.excerpt}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Tenant RAG Knowledge Sources */}
            <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-white uppercase font-mono flex items-center gap-1.5">
                  <BookOpen className="w-3.5 h-3.5 text-fabric-accent" />
                  Tenant RAG Knowledge ({knowledge.length})
                </h3>
              </div>
              <form onSubmit={handleAddKnowledge} className="space-y-2">
                <input
                  required
                  value={docTitle}
                  onChange={(e) => setDocTitle(e.target.value)}
                  placeholder="Runbook / Policy title"
                  className="w-full px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
                />
                <input
                  required
                  value={docRef}
                  onChange={(e) => setDocRef(e.target.value)}
                  placeholder="Reference (e.g. CIS-AWS-2.1.5)"
                  className="w-full px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs font-mono text-white"
                />
                <textarea
                  required
                  minLength={10}
                  rows={3}
                  value={docContent}
                  onChange={(e) => setDocContent(e.target.value)}
                  placeholder="Paste approved security runbook or policy text..."
                  className="w-full px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
                />
                <button
                  type="submit"
                  className="w-full py-1.5 rounded bg-fabric-muted hover:bg-fabric-accent/30 border border-fabric-border text-xs text-white"
                >
                  Ingest Tenant Knowledge
                </button>
              </form>
              {knowledge.length > 0 && (
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {knowledge.map((k) => (
                    <div key={k.id} className="p-2 rounded bg-fabric-bg border border-fabric-border text-[11px]">
                      <p className="text-white font-medium truncate">{k.title}</p>
                      <p className="font-mono text-fabric-dim truncate">
                        {k.source_reference} · {k.embedding_model}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
