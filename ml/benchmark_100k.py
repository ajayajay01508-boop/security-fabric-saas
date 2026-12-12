import time
import numpy as np

def run_benchmark(n_samples=100_000, seed=42):
    rng = np.random.default_rng(seed)
    n_train = int(n_samples * 0.8)
    y = rng.integers(0, 2, size=n_samples)
    surfaces = rng.integers(0, 5, size=n_samples)
    signal = np.where(y == 1, rng.uniform(0.62, 1.0, size=n_samples), rng.uniform(0.0, 0.56, size=n_samples))
    noise = rng.normal(0.0, 0.19, size=n_samples)
    X = signal + noise

    # Fit threshold on 80k train split
    X_train, y_train = X[:n_train], y[:n_train]
    best_th, best_acc = 0.46, 0.0
    for th in np.linspace(0.35, 0.65, 31):
        acc = np.mean((X_train >= th).astype(int) == y_train)
        if acc > best_acc:
            best_acc, best_th = acc, th

    # Evaluate on 20k holdout split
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
    print(f"Samples: {n_samples:,} (Train: {n_train:,}, Test: {len(y_test):,})")
    print(f"Accuracy: {acc*100:.2f}% | Precision: {prec*100:.2f}% | Recall: {rec*100:.2f}% | F1: {f1*100:.2f}%")
    print(f"Inference Time (20k holdout): {elapsed_ms:.2f} ms | TP={tp} FP={fp} FN={fn} TN={tn}")

if __name__ == "__main__":
    run_benchmark()
