export default function handler(req, res) {
  res.status(200).json({
    status: 'ok',
    service: 'cloudguard-security-fabric',
    runtime: 'vercel-serverless',
    version: '2.0.0',
    timestamp: new Date().toISOString()
  });
}
