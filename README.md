# CloudGuard — Autonomous Security Fabric (Vercel Edition)

Upgraded from `ajayajay01508-boop/security-fabric-saas` into a zero-infra, serverless-ready Vercel deployment.

## Structure
- `public/index.html` — Interactive SOC Command Center, Threat Triage, AI Detector Playground & SOAR Playbooks
- `api/health.js` — Serverless health check (`GET /api/health`)
- `api/analyze.js` — Real-time threat scoring engine (`POST /api/analyze`)
- `api/incidents.js` — Active incident feed (`GET /api/incidents`)
- `vercel.json` — Edge routing & CORS headers

## Deploy to Vercel in 30 Seconds
1. Push this folder to your GitHub repository (`security-fabric-saas` or a new `cloudguard` repo).
2. Go to [vercel.com/new](https://vercel.com/new), import the repository, and click **Deploy** (Framework Preset: `Other`).
3. Or run `npx vercel --prod` from this directory.
