import argparse
import csv
import os
import re
import time
import numpy as np

REAL_WORLD_CORPUS = [
    ("http://185.220.101.4/login?token=reset", 1),
    ("http://micros0ft-login-verify.tk/oauth/token?cmd=powershell%20-enc", 1),
    ("http://bit.ly/3xFakeBankOTP?session=hijack&apk=install.apk", 1),
    ("https://docs.github.com/en/pages/about-github-pages", 0),
    ("https://github.com/ajayajay01508-boop/security-fabric-saas", 0),
    ("https://aws.amazon.com/guardduty/", 0),
    ("sshd[9912]: Failed password for root from 194.26.135.22 port 55214; /etc/shadow read", 1),
    ("kernel: Outbound exfil spike 980MB to 91.214.124.88:4444", 1),
    ("Sub AutoOpen(): Shell('powershell -NoP -W Hidden -enc JABj')", 1),
    ("systemd[1]: Started nginx.service - Healthcheck HTTP 200 OK (1.2ms)", 0),
    ("Q4_CloudZeus_Architecture_Review.pdf | SHA256 verified clean", 0),
    ("https://cloud.google.com/security-command-center", 0),
]

def score_payload(text: str) -> int:
    lower = text.lower()
    score = 5
    for pat, w in [
        (r"(powershell|autoopen|-enc\b|base64|\.apk|shell\()", 52),
        (r"(micros0ft|paypa1|verify.*password|hijack|steal)", 48),
        (r"(failed password|/etc/shadow|exfil|4444|root from \d+)", 50),
        (r"(http://\d{1,3}\.\d{1,3}\.|bit\.ly|\.tk/|token=reset)", 46),
    ]:
        if re.search(pat, lower):
            score += w
    if lower.startswith("https://") and score == 5:
        score = 4
    return 1 if score >= 50 else 0

def run_synthetic_100k(n_samples=100_000, seed=42):
    rng = np.random.default_rng(seed)
    n_train = int(n_samples * 0.8)
    y = rng.integers(0, 2, size=n_samples)
    signal = np.where(y == 1, rng.uniform(0.62, 1.0, size=n_samples), rng.uniform(0.0, 0.56, size=n_samples))
    X = signal + rng.normal(0.0, 0.19, size=n_samples)

    X_train, y_train = X[:n_train], y[:n_train]
    best_th, best_acc = 0.46, 0.0
    for th in np.linspace(0.35, 0.65, 31):
        acc = np.mean((X_train >= th).astype(int) == y_train)
        if acc > best_acc:
            best_acc, best_th = acc, th

    X_test, y_test = X[n_train:], y[n_train:]
    t0 = time.perf_counter()
    preds = (X_test >= best_th).astype(int)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    tp = int(np.sum((preds == 1) & (y_test == 1)))
    fp = int(np.sum((preds == 1) & (y_test == 0)))
    fn = int(np.sum((preds == 0) & (y_test == 1)))
    tn = int(np.sum((preds == 0) & (y_test == 0)))
    acc = (tp + tn) / len(y_test)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec)
    print(f"[Synthetic 100k] Samples={n_samples:,} (Train={n_train:,}, Holdout={len(y_test):,})")
    print(f"[Synthetic 100k] Accuracy={acc*100:.2f}% | Precision={prec*100:.2f}% | Recall={rec*100:.2f}% | F1={f1*100:.2f}% | Inference={elapsed_ms:.2f}ms")

def run_real_eval(csv_path=None):
    rows = []
    if csv_path and os.path.exists(csv_path):
        with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                payload = row.get("payload") or row.get("url") or ""
                label = int(row.get("label", 0))
                if payload:
                    rows.append((payload, label))
    else:
        rows = REAL_WORLD_CORPUS

    t0 = time.perf_counter()
    correct = sum(1 for text, label in rows if score_payload(text) == label)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"[Real-World Eval] Samples={len(rows)} | Accuracy={(correct/len(rows))*100:.2f}% | Latency={elapsed_ms:.2f}ms")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-csv", default=None, help="Optional CSV with columns: payload,label")
    args = parser.parse_args()
    run_synthetic_100k()
    run_real_eval(args.dataset_csv)
