export default function handler(req, res) {
  const incidents = [
    {
      id: 'INC-2041',
      title: 'Distributed Credential Stuffing on /auth/login',
      severity: 'high',
      status: 'investigating',
      assignee: 'SOC-Auto',
      createdAt: new Date(Date.now() - 14 * 60000).toISOString()
    },
    {
      id: 'INC-2040',
      title: 'Anomalous Egress Spike to Unverified ASN',
      severity: 'critical',
      status: 'contained',
      assignee: 'Ajay (Lead)',
      createdAt: new Date(Date.now() - 60 * 60000).toISOString()
    }
  ];
  res.status(200).json({ count: incidents.length, incidents });
}
