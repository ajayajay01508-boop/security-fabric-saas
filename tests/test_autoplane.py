import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from fastapi.testclient import TestClient
from backend.autoplane_server import app

client = TestClient(app)

def test_health_and_posture():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "healthy"
    p = client.get("/api/cloud/posture")
    assert p.status_code == 200 and "aws" in p.json()["providers"]

def test_aws_readonly_probe():
    r = client.get("/api/cloud/aws/live-check")
    assert r.status_code == 200 and "mode" in r.json()

def test_remediate_and_report():
    r = client.post("/api/cloud/remediate", json={"provider": "all", "action": "auto-heal"})
    assert r.status_code == 200
    assert r.json()["providers"]["aws"]["drifts"] == 0
    rep = client.get("/api/cloud/report")
    assert rep.status_code == 200 and rep.json()["compliance_pct"] == 100.0
