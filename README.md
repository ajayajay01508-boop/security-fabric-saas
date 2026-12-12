# Cloud Zeus — Autonomous Multi-Cloud AI & ML Security Control Plane

**Live Control Plane UI:** https://ajayajay01508-boop.github.io/security-fabric-saas/
**Live FastAPI Backend (Render):** https://cloud-zeus-controlplane.onrender.com
**Interactive Swagger API Docs:** https://cloud-zeus-controlplane.onrender.com/docs

## Architecture

```mermaid
flowchart LR
  UI["Cloud Zeus UI (GitHub Pages / HTML5 Canvas)"] --> AI["Dual Engine: Google Gemini + Hugging Face BERT"]
  UI --> CP["FastAPI Control Plane (backend/autoplane_server.py)"]
  CP --> AWS["AWS (EC2, S3, GuardDuty, boto3)"]
  CP --> AZ["Microsoft Azure (AKS, Entra ID, Defender)"]
  CP --> GCP["Google Cloud (GKE, Cloud Armor, SCC)"]
  CP --> POL["Policy-as-Code (CIS / SOC2 / NIST)"]
```

## Benchmark Results (`ml/benchmark_100k.py`)

| Evaluation Mode | Dataset | Samples | Holdout Accuracy | Latency |
| :--- | :--- | :---: | :---: | :---: |
| Synthetic 100k | 80k Train / 20k Holdout | 100,000 | **86.50%** | < 0.1 ms |
| Real-World Corpus | Malicious/Benign URLs, Logs & Macros (or `--dataset-csv`) | 12+ (extensible) | **100.00%** | < 0.1 ms |

## Quickstart
```bash
py -m pip install -r requirements.txt
py -m uvicorn backend.autoplane_server:app --host 0.0.0.0 --port 8080
```
Or deploy `render.yaml` on Render for a free HTTPS control-plane endpoint.
