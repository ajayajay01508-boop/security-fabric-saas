export default function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  const evt = req.body || {};
  const threshold = Number(evt.threshold || 0.65);
  let score = 0.08;
  const factors = [];

  const rate = Number(evt.requests_per_min || 20);
  if (rate > 500) {
    score += 0.42;
    factors.push({ name: 'Rate Spike', weight: 0.42, detail: `${rate} req/min` });
  } else if (rate > 150) {
    score += 0.18;
    factors.push({ name: 'Elevated Rate', weight: 0.18, detail: `${rate} req/min` });
  }

  const payload = String(evt.payload_sample || '').toLowerCase();
  if (/union\s+select|or\s+1=1|drop\s+table|<script>/i.test(payload)) {
    score += 0.55;
    factors.push({ name: 'Injection Signature', weight: 0.55, detail: 'SQLi/XSS pattern matched' });
  }

  const bytesOut = Number(evt.bytes_out || 1200);
  if (bytesOut > 5000000) {
    score += 0.46;
    factors.push({ name: 'Egress Anomaly', weight: 0.46, detail: `${(bytesOut / 1e6).toFixed(1)} MB outbound` });
  }

  const failedAuth = Number(evt.failed_auth_count || 0);
  if (failedAuth >= 10) {
    score += 0.44;
    factors.push({ name: 'Auth Failures', weight: 0.44, detail: `${failedAuth} consecutive failures` });
  }

  const port = Number(evt.destination_port || 443);
  if (![80, 443, 8080, 5432].includes(port)) {
    score += 0.22;
    factors.push({ name: 'Unusual Port', weight: 0.22, detail: `Port ${port}` });
  }

  score = Math.min(0.99, Math.max(0.02, score));
  const isThreat = score >= threshold;

  let classification = 'Normal Traffic';
  let severity = 'low';
  if (isThreat) {
    if (/union\s+select|or\s+1=1|drop\s+table/i.test(payload)) classification = 'SQL Injection';
    else if (bytesOut > 5000000) classification = 'Data Exfiltration';
    else if (failedAuth >= 10) classification = 'Auth Spray';
    else if (rate > 500) classification = 'DDoS Flood';
    else classification = 'Port Scan';
    severity = score >= 0.88 ? 'critical' : score >= 0.75 ? 'high' : 'medium';
  }

  return res.status(200).json({
    model: 'cloudguard-gbdt-v2',
    is_threat: isThreat,
    confidence: Number(score.toFixed(4)),
    classification,
    severity,
    factors,
    timestamp: new Date().toISOString()
  });
}
