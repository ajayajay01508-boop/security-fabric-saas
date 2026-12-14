"""Leakage-free dataset partitioning and comprehensive BERT evaluation service."""
from dataclasses import dataclass
import hashlib
import time
from typing import Any
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_fscore_support,
)


def _normalize_text_hash(text: str) -> str:
    norm = " ".join(text.lower().split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def validate_no_leakage(
    train_texts: list[str],
    val_texts: list[str],
    test_texts: list[str],
) -> tuple[bool, int]:
    """Verify zero exact/normalized duplicate overlap across train, validation, and test splits."""
    h_train = {_normalize_text_hash(t) for t in train_texts}
    h_val = {_normalize_text_hash(t) for t in val_texts}
    h_test = {_normalize_text_hash(t) for t in test_texts}
    overlap = len(h_train & h_val) + len(h_train & h_test) + len(h_val & h_test)
    return overlap == 0, overlap


@dataclass
class EvaluationReport:
    model_name: str
    model_version: str
    dataset_version: str
    macro_f1: float
    weighted_f1: float
    per_class_precision: dict[str, float]
    per_class_recall: dict[str, float]
    confusion_matrix: list[list[int]]
    pr_auc: float | None
    false_positive_rate: float
    expected_calibration_error: float
    avg_inference_latency_ms: float
    model_size_bytes: int


class ModelEvaluationService:
    """Computes reproducible classification, calibration, latency, and size metrics."""

    def evaluate(
        self,
        *,
        y_true: list[str],
        y_pred: list[str],
        y_prob_positive: list[float] | None = None,
        y_confidences: list[float] | None = None,
        labels: list[str],
        model_name: str,
        model_version: str,
        dataset_version: str,
        latencies_ms: list[float] | None = None,
        model_size_bytes: int = 0,
    ) -> EvaluationReport:
        if len(y_true) != len(y_pred) or not y_true:
            raise ValueError("y_true and y_pred must be non-empty and equal length")

        p, r, _, _ = precision_recall_fscore_support(
            y_true, y_pred, labels=labels, zero_division=0
        )
        _, _, macro_f1, _ = precision_recall_fscore_support(
            y_true, y_pred, labels=labels, average="macro", zero_division=0
        )
        _, _, weighted_f1, _ = precision_recall_fscore_support(
            y_true, y_pred, labels=labels, average="weighted", zero_division=0
        )
        cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()

        # False-positive rate treating 'benign' as negative class when present
        neg_label = "benign" if "benign" in labels else labels[0]
        neg_total = sum(1 for t in y_true if t == neg_label)
        fp = sum(1 for t, pred in zip(y_true, y_pred, strict=True) if t == neg_label and pred != neg_label)
        fpr = round(fp / neg_total, 4) if neg_total > 0 else 0.0

        pr_auc: float | None = None
        if y_prob_positive is not None and len(y_prob_positive) == len(y_true):
            y_bin = [0 if t == neg_label else 1 for t in y_true]
            if len(set(y_bin)) == 2:
                pr_auc = round(float(average_precision_score(y_bin, y_prob_positive)), 4)

        ece = 0.0
        if y_confidences is not None and len(y_confidences) == len(y_true):
            ece = self._compute_ece(y_true, y_pred, y_confidences)

        avg_lat = round(sum(latencies_ms) / len(latencies_ms), 3) if latencies_ms else 0.0

        return EvaluationReport(
            model_name=model_name,
            model_version=model_version,
            dataset_version=dataset_version,
            macro_f1=round(float(macro_f1), 4),
            weighted_f1=round(float(weighted_f1), 4),
            per_class_precision={lbl: round(float(val), 4) for lbl, val in zip(labels, p, strict=True)},
            per_class_recall={lbl: round(float(val), 4) for lbl, val in zip(labels, r, strict=True)},
            confusion_matrix=cm,
            pr_auc=pr_auc,
            false_positive_rate=fpr,
            expected_calibration_error=ece,
            avg_inference_latency_ms=avg_lat,
            model_size_bytes=model_size_bytes,
        )

    def _compute_ece(
        self, y_true: list[str], y_pred: list[str], confidences: list[float], n_bins: int = 5
    ) -> float:
        total = len(y_true)
        ece = 0.0
        for b in range(n_bins):
            low, high = b / n_bins, (b + 1) / n_bins
            idxs = [
                i for i, c in enumerate(confidences) if (low <= c < high) or (b == n_bins - 1 and c == 1.0)
            ]
            if not idxs:
                continue
            acc = sum(1 for i in idxs if y_true[i] == y_pred[i]) / len(idxs)
            avg_conf = sum(confidences[i] for i in idxs) / len(idxs)
            ece += (len(idxs) / total) * abs(acc - avg_conf)
        return round(ece, 4)

    def benchmark_latency(self, fn: Any, samples: list[dict[str, Any]]) -> list[float]:
        latencies: list[float] = []
        for s in samples:
            t0 = time.perf_counter()
            fn(s)
            latencies.append((time.perf_counter() - t0) * 1000.0)
        return latencies
