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
