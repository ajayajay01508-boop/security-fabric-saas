import { expect, Page, test } from '@playwright/test'

const analystUser = {
  id: 1,
  email: 'analyst@example.com',
  full_name: 'Zeus Analyst',
  organization: 'Cloud Zeus',
  is_active: true,
  is_superuser: true,
}

async function setupAttackGraphRoutes(page: Page) {
  let ingested = false

  await page.route('http://localhost:8000/**', async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    const path = url.pathname

    if (path === '/auth/token' && req.method() === 'POST') {
      return route.fulfill({ json: { access_token: 'e2e-token', token_type: 'bearer' } })
    }
    if (path === '/alerts/stats') return route.fulfill({ json: { total: 0, open: 0, critical: 0, high: 0, medium: 0, low: 0 } })
    if (path === '/alerts') return route.fulfill({ json: [] })
    if (path === '/auth/me') {
      return route.fulfill({ json: analystUser })
    }
    if (path === '/api/v1/attack-graph/ingest' && req.method() === 'POST') {
      ingested = true
      return route.fulfill({
        json: {
          snapshot_id: 'snap-1',
          snapshot_version: 1,
          source_mode: 'synthetic_fixture',
          node_count: 10,
          edge_count: 9,
          attack_path_count: 2,
        },
      })
    }
    if (path === '/api/v1/attack-graph/overview') {
      if (!ingested) {
        return route.fulfill({
          json: {
            has_data: false,
            snapshot: null,
            severity_breakdown: { critical: 0, high: 0, medium: 0, low: 0 },
            chokepoints: [],
          },
        })
      }
      return route.fulfill({
        json: {
          has_data: true,
          snapshot: {
            id: 'snap-1',
            snapshot_version: 1,
            account_id: '123456789012',
            source_mode: 'synthetic_fixture',
            node_count: 10,
            edge_count: 9,
            critical_asset_count: 4,
            attack_path_count: 2,
          },
          severity_breakdown: { critical: 1, high: 1, medium: 0, low: 0 },
          chokepoints: [{ node_external_id: 'arn:aws:iam::123456789012:role/WebAppInstanceRole', paths_traversed: 2 }],
        },
      })
    }
    if (path === '/api/v1/attack-graph/nodes') {
      return route.fulfill({
        json: {
          items: [
            {
              id: 'n1',
              external_id: 'cidr:0.0.0.0/0',
              node_type: 'internet_cidr',
              label: 'Internet (0.0.0.0/0)',
              is_internet_exposed: true,
              is_privileged: false,
              is_crown_jewel: false,
              risk_tier: 'critical',
              provenance: 'observed',
              properties: {},
            },
            {
              id: 'n2',
              external_id: 'arn:aws:s3:::zeus-prod-customer-datalake',
              node_type: 's3_bucket',
              label: 'zeus-prod-customer-datalake',
              is_internet_exposed: true,
              is_privileged: false,
              is_crown_jewel: true,
              risk_tier: 'critical',
              provenance: 'observed',
              properties: { encrypted: false },
            },
          ],
        },
      })
    }
    if (path === '/api/v1/attack-graph/edges') {
      return route.fulfill({
        json: {
          items: [
            {
              id: 'e1',
              source_node_id: 'n1',
              target_node_id: 'n2',
              edge_type: 'exposed_to_internet',
              provenance: 'observed',
              confidence: 1.0,
              status: 'active',
              evidence_ref: 's3:bucket:zeus-prod-customer-datalake:public_access_block',
            },
          ],
        },
      })
    }
    if (path === '/api/v1/attack-paths') {
      return route.fulfill({
        json: {
          items: [
            {
              id: 'path-1',
              snapshot_id: 'snap-1',
              entry_type: 'internet_cidr',
              target_asset_type: 's3_bucket',
              hop_count: 1,
              risk_score: 90.0,
              severity: 'critical',
              steps: [
                { position: 0, node_id: 'n1', label: 'Internet (0.0.0.0/0)', node_type: 'internet_cidr', edge_type: 'exposed_to_internet', provenance: 'observed', evidence_ref: 's3:bucket:public' },
                { position: 1, node_id: 'n2', label: 'zeus-prod-customer-datalake', node_type: 's3_bucket' },
              ],
            },
          ],
        },
      })
    }
    if (path === '/api/v1/attack-paths/path-1') {
      return route.fulfill({
        json: {
          path: {
            id: 'path-1',
            steps: [
              { position: 0, node_id: 'n1', label: 'Internet (0.0.0.0/0)', node_type: 'internet_cidr', edge_type: 'exposed_to_internet', provenance: 'observed', evidence_ref: 's3:bucket:public' },
              { position: 1, node_id: 'n2', label: 'zeus-prod-customer-datalake', node_type: 's3_bucket' },
            ],
          },
          mitre_mappings: [
            { technique_id: 'T1190', technique_name: 'Exploit Public-Facing Application', mapping_kind: 'directly_observed' },
          ],
          gemini_explanation: null,
          gemini_status: 'unavailable',
        },
      })
    }
    if (path === '/api/v1/attack-paths/path-1/explain' && req.method() === 'POST') {
      return route.fulfill({ json: { attack_path_id: 'path-1', gemini_status: 'unavailable', explanation: null } })
    }
    if (path === '/api/v1/attack-graph/identities') {
      return route.fulfill({ json: { identities: [], trust_and_escalation_edges: [] } })
    }
    if (path === '/api/v1/attack-graph/critical-assets') {
      return route.fulfill({
        json: {
          items: [
            { id: 'ca1', label: 'zeus-prod-customer-datalake', asset_type: 's3_bucket', criticality_tier: 'crown_jewel', reason: 'Public S3 bucket' },
          ],
        },
      })
    }
    return route.fulfill({ status: 404, json: { detail: 'Unhandled mock route' } })
  })
}

test('Attack Graph Explorer end-to-end flow', async ({ page }) => {
  await setupAttackGraphRoutes(page)
  await page.goto('/login')
  await page.getByLabel('Email').fill('analyst@example.com')
  await page.locator('#login-password').fill('Pass12345!')
  await page.getByRole('button', { name: /sign in/i }).click()
  await expect(page).toHaveURL(/\/dashboard$/)

  await page.getByRole('link', { name: 'Attack Graph' }).click()
  await expect(page.getByText('No Attack Graph Snapshot Yet')).toBeVisible()

  await page.getByRole('button', { name: 'Run Demo Discovery' }).click()
  await expect(page.getByText('Top Chokepoints')).toBeVisible()
  await expect(page.getByText('v1 (synthetic_fixture)')).toBeVisible()

  await page.getByRole('button', { name: 'Graph Explorer' }).click()
  await page.getByLabel('Search graph nodes').fill('datalake')
  await page.getByLabel('Filter edge provenance').selectOption('observed')

  await page.getByRole('button', { name: 'Attack Paths' }).click()
  await page.getByText('internet_cidr → s3_bucket').click()
  await expect(page.getByText('T1190')).toBeVisible()

  await page.getByRole('button', { name: 'Critical Assets' }).click()
  await expect(page.getByText('zeus-prod-customer-datalake')).toBeVisible()
})
