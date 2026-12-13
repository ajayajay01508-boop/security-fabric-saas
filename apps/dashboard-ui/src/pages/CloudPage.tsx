import { FormEvent, useCallback, useEffect, useState } from 'react'
import {
  Cloud,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  Plus,
  X,
  Eye,
} from 'lucide-react'
import clsx from 'clsx'
import {
  cloudApi,
  type CloudConnection,
  type CloudFinding,
  type CloudSyncRun,
} from '../lib/api'

const STATUS_BADGE: Record<string, string> = {
  connected: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  pending_validation: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  synchronizing: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  error: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
  not_configured: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  info: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
}

export function CloudPage() {
  const [postureMode, setPostureMode] = useState<string>('simulated-baseline')
  const [connections, setConnections] = useState<CloudConnection[]>([])
  const [selectedConnId, setSelectedConnId] = useState<string | null>(null)
  const [syncRuns, setSyncRuns] = useState<CloudSyncRun[]>([])
  const [findings, setFindings] = useState<CloudFinding[]>([])
  const [selectedFinding, setSelectedFinding] = useState<CloudFinding | null>(null)

  const [name, setName] = useState('')
  const [roleArn, setRoleArn] = useState('')
  const [externalId, setExternalId] = useState('')
  const [regionsInput, setRegionsInput] = useState('ap-south-1')

  const [severityFilter, setSeverityFilter] = useState('')
  const [serviceFilter, setServiceFilter] = useState('')
  const [regionFilter, setRegionFilter] = useState('')

  const [busyId, setBusyId] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const loadOverview = useCallback(async () => {
    try {
      const [postureRes, connRes] = await Promise.all([
        cloudApi.posture(),
        cloudApi.listAwsConnections(),
      ])
      setPostureMode(postureRes.data?.mode ?? 'simulated-baseline')
      const list = connRes.data || []
      setConnections(list)
      if (list.length > 0 && !selectedConnId) {
        setSelectedConnId(list[0].id)
      }
    } catch {
      setErrorMsg('Failed to load cloud posture or AWS connections.')
    }
  }, [selectedConnId])

  const loadFindings = useCallback(async () => {
    try {
      const res = await cloudApi.listFindings({
        severity: severityFilter || undefined,
        provider_service: serviceFilter || undefined,
        region: regionFilter || undefined,
        limit: 100,
      })
      setFindings(res.data || [])
    } catch {
      setErrorMsg('Failed to load OCSF cloud findings.')
    }
  }, [severityFilter, serviceFilter, regionFilter])

  const loadSyncRuns = useCallback(async (connId: string) => {
    try {
      const res = await cloudApi.listSyncRuns(connId)
      setSyncRuns(res.data || [])
    } catch {
      setSyncRuns([])
    }
  }, [])

  useEffect(() => {
    loadOverview()
  }, [loadOverview])

  useEffect(() => {
    loadFindings()
  }, [loadFindings])

  useEffect(() => {
    if (selectedConnId) {
      loadSyncRuns(selectedConnId)
    } else {
      setSyncRuns([])
    }
  }, [selectedConnId, loadSyncRuns])

  async function handleCreateConnection(e: FormEvent) {
    e.preventDefault()
    setErrorMsg(null)
    setSubmitting(true)
    try {
      const regions = regionsInput
        .split(',')
        .map((r) => r.trim())
        .filter(Boolean)
      const res = await cloudApi.createAwsConnection({
        name: name.trim(),
        role_arn: roleArn.trim() || undefined,
        external_id: externalId.trim() || undefined,
        regions: regions.length > 0 ? regions : ['ap-south-1'],
      })
      setName('')
      setRoleArn('')
      setExternalId('')
      setSelectedConnId(res.data.id)
      await loadOverview()
    } catch {
      setErrorMsg('Could not create AWS connection. Check Role ARN and fields.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleValidate(connId: string) {
    setErrorMsg(null)
    setBusyId(connId)
    try {
      await cloudApi.validateAwsConnection(connId)
      await loadOverview()
    } catch {
      setErrorMsg('AWS STS validation failed.')
    } finally {
      setBusyId(null)
    }
  }

  async function handleSync(connId: string) {
    setErrorMsg(null)
    setBusyId(connId)
    setSelectedConnId(connId)
    try {
      await cloudApi.syncAwsConnection(connId)
      await Promise.all([loadOverview(), loadSyncRuns(connId), loadFindings()])
    } catch {
      setErrorMsg('AWS sync failed.')
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <Cloud className="w-6 h-6 text-fabric-accent" />
            <h1 className="text-xl font-display font-bold text-white">
              Cloud Connectors &amp; OCSF 1.9.0 Findings
            </h1>
          </div>
          <p className="text-xs text-fabric-dim mt-1">
            Read-only AWS Security Hub, GuardDuty, CloudTrail, and Config ingestion normalized to OCSF 1.9.0.
          </p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 rounded border border-fabric-border bg-fabric-surface text-xs font-mono">
          <span
            className={clsx(
              'w-2 h-2 rounded-full',
              postureMode === 'live-connected' ? 'bg-emerald-400' : 'bg-amber-400'
            )}
          />
          <span className="text-fabric-text">POSTURE: {postureMode.toUpperCase()}</span>
        </div>
      </div>

      {errorMsg && (
        <div className="p-3 rounded border border-rose-500/40 bg-rose-500/10 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Top grid: AWS Connection Form + Connections List */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form
          onSubmit={handleCreateConnection}
          className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Plus className="w-4 h-4 text-fabric-accent" />
            <span>Add Read-Only AWS Connection</span>
          </div>
          <div>
            <label className="block text-xs text-fabric-dim mb-1">Connection Name</label>
            <input
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Prod AWS Security ReadOnly"
              className="w-full px-3 py-2 rounded bg-fabric-bg border border-fabric-border text-sm text-white focus:outline-none focus:border-fabric-accent"
            />
          </div>
          <div>
            <label className="block text-xs text-fabric-dim mb-1">IAM Role ARN (STS AssumeRole)</label>
            <input
              value={roleArn}
              onChange={(e) => setRoleArn(e.target.value)}
              placeholder="arn:aws:iam::123456789012:role/CloudZeusReadOnly"
              className="w-full px-3 py-2 rounded bg-fabric-bg border border-fabric-border text-xs font-mono text-white focus:outline-none focus:border-fabric-accent"
            />
          </div>
          <div>
            <label className="block text-xs text-fabric-dim mb-1">External ID (optional)</label>
            <input
              type="password"
              value={externalId}
              onChange={(e) => setExternalId(e.target.value)}
              placeholder="••••••••"
              className="w-full px-3 py-2 rounded bg-fabric-bg border border-fabric-border text-xs font-mono text-white focus:outline-none focus:border-fabric-accent"
            />
          </div>
          <div>
            <label className="block text-xs text-fabric-dim mb-1">Regions (comma-separated)</label>
            <input
              value={regionsInput}
              onChange={(e) => setRegionsInput(e.target.value)}
              placeholder="ap-south-1, us-east-1"
              className="w-full px-3 py-2 rounded bg-fabric-bg border border-fabric-border text-xs font-mono text-white focus:outline-none focus:border-fabric-accent"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2 px-3 rounded bg-fabric-accent hover:bg-fabric-accent/90 text-white text-xs font-semibold transition-colors disabled:opacity-50"
          >
            {submitting ? 'Creating...' : 'Create AWS Connection'}
          </button>
        </form>

        <div className="lg:col-span-2 bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Configured AWS Connections</h2>
            <span className="text-xs font-mono text-fabric-dim">{connections.length} total</span>
          </div>

          {connections.length === 0 ? (
            <div className="py-10 text-center text-xs text-fabric-dim">
              No AWS connections configured for this tenant yet.
            </div>
          ) : (
            <div className="space-y-3">
              {connections.map((conn) => (
                <div
                  key={conn.id}
                  onClick={() => setSelectedConnId(conn.id)}
                  className={clsx(
                    'p-3 rounded border transition-colors cursor-pointer space-y-2',
                    selectedConnId === conn.id
                      ? 'border-fabric-accent bg-fabric-bg/80'
                      : 'border-fabric-border bg-fabric-bg/40 hover:border-fabric-dim'
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-sm font-medium text-white">{conn.name}</p>
                      <p className="text-xs font-mono text-fabric-dim">
                        Account: {conn.account_id || 'Unvalidated'} · Regions: {conn.regions.join(', ')}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={clsx(
                          'px-2 py-0.5 text-[11px] font-mono rounded border',
                          STATUS_BADGE[conn.status] || STATUS_BADGE.not_configured
                        )}
                      >
                        {conn.status}
                      </span>
                      <button
                        type="button"
                        disabled={busyId === conn.id}
                        onClick={(e) => {
                          e.stopPropagation()
                          handleValidate(conn.id)
                        }}
                        className="px-2.5 py-1 rounded border border-fabric-border text-xs text-fabric-text hover:bg-fabric-muted flex items-center gap-1 disabled:opacity-50"
                      >
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Validate
                      </button>
                      <button
                        type="button"
                        disabled={busyId === conn.id}
                        onClick={(e) => {
                          e.stopPropagation()
                          handleSync(conn.id)
                        }}
                        className="px-2.5 py-1 rounded bg-fabric-accent/20 border border-fabric-accent/40 text-xs text-fabric-accent hover:bg-fabric-accent/30 flex items-center gap-1 disabled:opacity-50"
                      >
                        <RefreshCw className={clsx('w-3.5 h-3.5', busyId === conn.id && 'animate-spin')} />
                        Sync Now
                      </button>
                    </div>
                  </div>

                  {conn.permissions_status && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {Object.entries(conn.permissions_status).map(([svc, ok]) => (
                        <span
                          key={svc}
                          className={clsx(
                            'px-2 py-0.5 rounded text-[10px] font-mono border flex items-center gap-1',
                            ok
                              ? 'border-emerald-500/30 text-emerald-300 bg-emerald-500/10'
                              : 'border-rose-500/30 text-rose-300 bg-rose-500/10'
                          )}
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          {svc}: {ok ? 'OK' : 'DENIED'}
                        </span>
                      ))}
                    </div>
                  )}

                  {conn.last_error && (
                    <p className="text-xs text-rose-300 font-mono truncate">{conn.last_error}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Sync Run History */}
      {selectedConnId && (
        <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-3">
          <h2 className="text-sm font-semibold text-white">Recent Sync Runs</h2>
          {syncRuns.length === 0 ? (
            <p className="text-xs text-fabric-dim">No sync runs recorded for this connection yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-fabric-border text-fabric-dim font-mono">
                    <th className="py-2 pr-4">Status</th>
                    <th className="py-2 pr-4">Ingested</th>
                    <th className="py-2 pr-4">Deduplicated</th>
                    <th className="py-2 pr-4">Services</th>
                    <th className="py-2">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-fabric-border/50">
                  {syncRuns.map((run) => (
                    <tr key={run.id} className="text-fabric-text">
                      <td className="py-2 pr-4 font-mono">{run.status}</td>
                      <td className="py-2 pr-4 font-mono text-emerald-400">{run.findings_ingested}</td>
                      <td className="py-2 pr-4 font-mono text-fabric-dim">{run.findings_deduplicated}</td>
                      <td className="py-2 pr-4 font-mono truncate max-w-xs">
                        {run.services_checked.join(', ')}
                      </td>
                      <td className="py-2 font-mono text-fabric-dim">
                        {run.started_at ? new Date(run.started_at).toLocaleString() : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* OCSF Findings Explorer */}
      <div className="bg-fabric-surface border border-fabric-border rounded-lg p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white">
            OCSF 1.9.0 Normalized Findings ({findings.length})
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select
              aria-label="Filter by service"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white"
            >
              <option value="">All Services</option>
              <option value="securityhub">Security Hub</option>
              <option value="guardduty">GuardDuty</option>
              <option value="cloudtrail">CloudTrail</option>
              <option value="config">AWS Config</option>
            </select>
            <input
              aria-label="Filter by region"
              value={regionFilter}
              onChange={(e) => setRegionFilter(e.target.value)}
              placeholder="Region (e.g. ap-south-1)"
              className="px-2.5 py-1.5 rounded bg-fabric-bg border border-fabric-border text-xs text-white w-40"
            />
          </div>
        </div>

        {findings.length === 0 ? (
          <div className="py-10 text-center text-xs text-fabric-dim">
            No normalized cloud findings match the current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-fabric-border text-fabric-dim font-mono">
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Service</th>
                  <th className="py-2 pr-3">Title</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2 pr-3">Region</th>
                  <th className="py-2 pr-3">OCSF</th>
                  <th className="py-2 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-fabric-border/50">
                {findings.map((f) => (
                  <tr key={f.id} className="hover:bg-fabric-bg/40">
                    <td className="py-2.5 pr-3">
                      <span
                        className={clsx(
                          'px-2 py-0.5 rounded border font-mono text-[10px] uppercase',
                          SEVERITY_BADGE[f.severity] || SEVERITY_BADGE.info
                        )}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-fabric-text">{f.provider_service}</td>
                    <td className="py-2.5 pr-3 text-white font-medium max-w-xs truncate">{f.title}</td>
                    <td className="py-2.5 pr-3 font-mono text-fabric-dim max-w-xs truncate">
                      {f.resource_id}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-fabric-dim">{f.region}</td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-300">
                      {f.normalization_version} ({f.mapping_status})
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedFinding(f)}
                        className="px-2 py-1 rounded border border-fabric-border text-fabric-text hover:text-white hover:border-fabric-accent inline-flex items-center gap-1"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Finding Detail Modal */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-fabric-surface border border-fabric-border rounded-lg max-w-3xl w-full max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between px-4 py-3 border-b border-fabric-border">
              <div>
                <h3 className="text-sm font-semibold text-white">{selectedFinding.title}</h3>
                <p className="text-[11px] font-mono text-fabric-dim">
                  {selectedFinding.provider_service} · {selectedFinding.normalization_version} · Fingerprint:{' '}
                  {selectedFinding.event_fingerprint.slice(0, 16)}…
                </p>
              </div>
              <button
                type="button"
                aria-label="Close finding details"
                onClick={() => setSelectedFinding(null)}
                className="p-1 text-fabric-dim hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 overflow-y-auto space-y-4 text-xs">
              {selectedFinding.description && (
                <p className="text-fabric-text">{selectedFinding.description}</p>
              )}
              <div>
                <p className="font-mono text-fabric-dim mb-1 uppercase">OCSF 1.9.0 Normalized Event</p>
                <pre className="p-3 rounded bg-fabric-bg border border-fabric-border overflow-x-auto text-[11px] font-mono text-emerald-300">
                  {JSON.stringify(selectedFinding.normalized_event, null, 2)}
                </pre>
              </div>
              {selectedFinding.evidence_reference && (
                <div>
                  <p className="font-mono text-fabric-dim mb-1 uppercase">Evidence Reference</p>
                  <pre className="p-3 rounded bg-fabric-bg border border-fabric-border overflow-x-auto text-[11px] font-mono text-fabric-text">
                    {JSON.stringify(selectedFinding.evidence_reference, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
