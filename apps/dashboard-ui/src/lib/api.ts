import axios from 'axios'

const BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

export const api = axios.create({ baseURL: BASE_URL })

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('access_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (r) => r,
  (err) => {
    // A failed sign-in must remain on the page so the form can show its error.
    // Only expire an existing session for protected endpoint failures.
    if (err.response?.status === 401 && !err.config?.url?.endsWith('/auth/token')) {
      localStorage.removeItem('access_token')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

// ─── Auth ────────────────────────────────────────────────────────
export const authApi = {
  login: (email: string, password: string) =>
    api.post('/auth/token', new URLSearchParams({ username: email, password }), {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    }),
  register: (data: { email: string; password: string; full_name: string; organization: string }) =>
    api.post('/auth/register', data),
  me: () => api.get('/auth/me'),
  logout: () => api.delete('/auth/token'),
}

// ─── Alerts ──────────────────────────────────────────────────────
export const alertsApi = {
  list: (params?: { severity?: string; status?: string; q?: string; limit?: number; offset?: number }) =>
    api.get('/alerts', { params }),
  export: (params?: { severity?: string; status?: string }) =>
    api.get('/alerts/export', { params, responseType: 'blob' }),
  search: (q: string, limit = 50) =>
    api.get('/alerts', { params: { q, limit } }),
  stats: () => api.get('/alerts/stats'),
  get: (id: number) => api.get(`/alerts/${id}`),
  acknowledge: (id: number, note?: string) =>
    api.patch(`/alerts/${id}/acknowledge`, { note }),
  resolve: (id: number) => api.patch(`/alerts/${id}/resolve`),
}

// ─── Payments ────────────────────────────────────────────────────
export const paymentsApi = {
  status: () => api.get('/payments/status'),
  subscribe: (plan: string) => api.post('/payments/subscribe', { plan }),
  portal: () => api.post('/payments/portal'),
}

// ─── Telemetry ───────────────────────────────────────────────────
export const telemetryApi = {
  ingest: (event: object) => api.post('/telemetry/ingest', event),
  ingestBatch: (events: object[]) => api.post('/telemetry/ingest/batch', { events }),
}

// ─── Cloud Zeus Multi-Cloud & OCSF Findings ──────────────────────
export interface CloudConnection {
  id: string
  tenant_id: string
  provider: string
  name: string
  account_id?: string | null
  role_arn?: string | null
  regions: string[]
  status: string
  caller_arn?: string | null
  permissions_status?: Record<string, boolean> | null
  last_validated_at?: string | null
  last_synced_at?: string | null
  last_error?: string | null
  created_at?: string | null
}

export interface CloudSyncRun {
  id: string
  cloud_connection_id: string
  status: string
  services_checked: string[]
  findings_ingested: number
  findings_deduplicated: number
  error_summary?: string | null
  started_at?: string | null
  completed_at?: string | null
}

export interface CloudFinding {
  id: string
  tenant_id: string
  cloud_connection_id: string
  provider: string
  provider_finding_id: string
  provider_service: string
  account_id: string
  region: string
  resource_id: string
  finding_type: string
  severity: string
  title: string
  description?: string | null
  first_seen_at?: string | null
  last_seen_at?: string | null
  event_fingerprint: string
  source_event_reference: string
  normalized_event: Record<string, unknown>
  normalization_version: string
  mapping_status: string
  evidence_reference?: Record<string, unknown> | null
  investigation_status: string
  created_at?: string | null
}

export const cloudApi = {
  posture: () => api.get('/api/v1/cloud/posture'),
  listAwsConnections: () => api.get<CloudConnection[]>('/api/v1/cloud/aws/connections'),
  createAwsConnection: (data: {
    name: string
    role_arn?: string
    external_id?: string
    regions: string[]
  }) => api.post<CloudConnection>('/api/v1/cloud/aws/connections', data),
  validateAwsConnection: (connectionId: string) =>
    api.post<CloudConnection>(`/api/v1/cloud/aws/connections/${connectionId}/validate`),
  syncAwsConnection: (connectionId: string) =>
    api.post<CloudSyncRun>(`/api/v1/cloud/aws/connections/${connectionId}/sync`),
  listSyncRuns: (connectionId: string) =>
    api.get<CloudSyncRun[]>(`/api/v1/cloud/aws/connections/${connectionId}/sync-runs`),
  listFindings: (params?: {
    severity?: string
    provider_service?: string
    region?: string
    limit?: number
  }) => api.get<CloudFinding[]>('/api/v1/cloud/findings', { params }),
  getFinding: (findingId: string) =>
    api.get<CloudFinding>(`/api/v1/cloud/findings/${findingId}`),
}

// ─── Zeus Intelligence Core (Phase 3) ────────────────────────────
export interface ZeusAnalysisBundle {
  finding_id: string
  classification: {
    id: string
    label: string
    confidence: number
    calibrated_probability: number
    probabilities: Record<string, number>
    model_name: string
    model_version: string
    status: string
    error_message?: string | null
  } | null
  anomaly: {
    id: string
    anomaly_score: number
    is_anomalous: boolean
    detector_name: string
    detector_version: string
    feature_references: Record<string, number>
    detected_signals: string[]
    status: string
  } | null
  risk_assessment: {
    id?: string
    score: number
    severity: string
    scoring_version: string
    contributing_factors: Array<{
      factor: string
      weight: number
      raw_value: unknown
      contribution: number
      evidence_ref?: string | null
    }>
    evidence_references: string[]
  } | null
  investigation: {
    id: string
    status: string
    severity: string
    summary: string
    correlation_id: string
    structured_payload: {
      observed_facts?: Array<{ statement: string; evidence_ref: string }>
      inferences?: Array<{ statement: string; supporting_fact_refs: string[] }>
      hypotheses?: Array<{ statement: string; requires_validation: boolean; validation_steps: string[] }>
      recommended_actions?: Array<{
        title: string
        category: string
        priority: string
        rationale: string
        requires_human_approval: boolean
        evidence_refs: string[]
      }>
      possible_attack_techniques?: string[]
    }
    model_metadata: {
      provider?: string
      model_id?: string
      reasoning_level?: string | null
      prompt_tokens?: number
      output_tokens?: number
      latency_ms?: number
      status?: string
    }
    confidence_metadata: {
      overall_confidence?: number
      evidence_completeness?: number
      calibration_note?: string
    }
    created_at?: string | null
  } | null
  evidence?: Array<{
    id: string
    source_type: string
    source_reference: string
    excerpt: string
    correlation_reason?: string | null
  }>
  related_finding_ids?: string[]
}

export interface KnowledgeSource {
  id: string
  title: string
  source_type: string
  source_reference: string
  content_hash: string
  embedding_model: string
  embedding_version: string
  created_at?: string | null
}

export const zeusApi = {
  health: () => api.get('/api/v1/zeus/health'),
  models: () => api.get('/api/v1/zeus/models'),
  usage: () => api.get('/api/v1/zeus/usage'),
  classifyFinding: (findingId: string) =>
    api.post(`/api/v1/findings/${findingId}/classify`),
  analyzeFinding: (findingId: string) =>
    api.post<ZeusAnalysisBundle>(`/api/v1/findings/${findingId}/analyze`),
  getFindingAnalysis: (findingId: string) =>
    api.get<ZeusAnalysisBundle>(`/api/v1/findings/${findingId}/analysis`),
  query: (data: { question: string; finding_id?: string; incident_id?: string }) =>
    api.post('/api/v1/zeus/query', data),
  listKnowledge: () => api.get<KnowledgeSource[]>('/api/v1/knowledge/sources'),
  addKnowledge: (data: {
    title: string
    source_type: string
    source_reference: string
    content: string
  }) => api.post<KnowledgeSource>('/api/v1/knowledge/sources', data),
}

// ─── Attack Graph Intelligence (Phase 4) ──────────────────────────
export const attackGraphApi = {
  overview: () => api.get('/api/v1/attack-graph/overview'),
  ingest: (body: { mode: 'aws_connection' | 'synthetic_fixture'; cloud_connection_id?: string; account_id?: string; region?: string }) =>
    api.post('/api/v1/attack-graph/ingest', body),
  nodes: (params?: { node_type?: string; exposed_only?: boolean; privileged_only?: boolean; limit?: number }) =>
    api.get('/api/v1/attack-graph/nodes', { params }),
  edges: (params?: { edge_type?: string; provenance?: string; status?: string; limit?: number }) =>
    api.get('/api/v1/attack-graph/edges', { params }),
  identities: () => api.get('/api/v1/attack-graph/identities'),
  criticalAssets: () => api.get('/api/v1/attack-graph/critical-assets'),
  mitreTechniques: () => api.get('/api/v1/attack-graph/mitre/techniques'),
  paths: (params?: { severity?: string; min_score?: number; limit?: number }) =>
    api.get('/api/v1/attack-paths', { params }),
  pathDetail: (pathId: string) => api.get(`/api/v1/attack-paths/${pathId}`),
  explainPath: (pathId: string) => api.post(`/api/v1/attack-paths/${pathId}/explain`),
}
