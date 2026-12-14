"""Behavioral anomaly detection engine using scikit-learn IsolationForest and structured feature pipelines."""
from datetime import UTC, datetime
import math
from typing import Any
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.intelligence.schemas import AnomalyResultSchema

FEATURE_NAMES = (
    "severity_rank",
    "event_frequency_1h",
    "resource_access_deviation",
    "privilege_change_signal",
    "off_hours_utc",
    "public_exposure_signal",
    "unique_regions_24h",
    "cross_service_count",
)

SEVERITY_NUMERIC = {"info": 1.0, "low": 2.0, "medium": 3.0, "high": 4.0, "critical": 5.0}


class AnomalyDetector:
    """Structured numerical behavioral anomaly detector (IsolationForest + baseline signals)."""

    detector_name = "zeus-isolation-forest"
    detector_version = "iforest-1.0.0"

    def __init__(self, contamination: float = 0.08, random_state: int = 42):
        self._scaler = StandardScaler()
        self._model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=random_state,
        )
        self._fit_baseline(random_state=random_state)

    def _fit_baseline(self, random_state: int) -> None:
        """Fit baseline distribution on documented normal cloud-telemetry feature ranges."""
        rng = np.random.default_rng(random_state)
        n = 400
        baseline = np.column_stack(
            [
                rng.choice([1.0, 2.0, 3.0], size=n, p=[0.5, 0.35, 0.15]),  # severity_rank
                rng.uniform(1.0, 8.0, size=n),  # event_frequency_1h
                rng.uniform(0.0, 1.5, size=n),  # resource_access_deviation
                rng.choice([0.0, 1.0], size=n, p=[0.95, 0.05]),  # privilege_change_signal
                rng.choice([0.0, 1.0], size=n, p=[0.85, 0.15]),  # off_hours_utc
                rng.choice([0.0, 1.0], size=n, p=[0.92, 0.08]),  # public_exposure_signal
                rng.choice([1.0, 2.0], size=n, p=[0.85, 0.15]),  # unique_regions_24h
                rng.choice([1.0, 2.0], size=n, p=[0.8, 0.2]),  # cross_service_count
            ]
        )
        scaled = self._scaler.fit_transform(baseline)
        self._model.fit(scaled)

    def extract_features(self, event: dict[str, Any]) -> dict[str, float]:
        """Extract and validate structured numerical features; raises ValueError on invalid/missing data."""
        if not isinstance(event, dict) or not event:
            raise ValueError("Event payload must be a non-empty dictionary")

        sev_raw = str(event.get("severity") or "").strip().lower()
        if sev_raw not in SEVERITY_NUMERIC:
            raise ValueError(f"Missing or invalid severity for feature extraction: {sev_raw!r}")

        freq = float(event.get("event_frequency_1h", 1.0))
        res_dev = float(event.get("resource_access_deviation", 0.2))
        unique_regions = float(event.get("unique_regions_24h", 1.0))
        cross_svc = float(event.get("cross_service_count", 1.0))

        for name, val in (
            ("event_frequency_1h", freq),
            ("resource_access_deviation", res_dev),
            ("unique_regions_24h", unique_regions),
            ("cross_service_count", cross_svc),
        ):
            if math.isnan(val) or math.isinf(val) or val < 0:
                raise ValueError(f"Invalid numerical feature {name}={val}")

        title_desc = f"{event.get('title', '')} {event.get('finding_type', '')} {event.get('description', '')}".lower()
        priv_signal = float(
            event.get(
                "privilege_change_signal",
                1.0
                if any(
                    kw in title_desc
                    for kw in ("iam", "assumerole", "privilege", "admin", "root", "policy")
                )
                else 0.0,
            )
        )
        pub_signal = float(
            event.get(
                "public_exposure_signal",
                1.0 if any(kw in title_desc for kw in ("public", "0.0.0.0/0", "open ssh", "s3")) else 0.0,
            )
        )

        off_hours = float(event.get("off_hours_utc", 0.0))
        ts = event.get("first_seen_at") or event.get("last_seen_at")
        if isinstance(ts, datetime):
            hr = ts.astimezone(UTC).hour
            off_hours = 1.0 if (hr < 6 or hr >= 22) else 0.0

        return {
            "severity_rank": SEVERITY_NUMERIC[sev_raw],
            "event_frequency_1h": freq,
            "resource_access_deviation": res_dev,
            "privilege_change_signal": priv_signal,
            "off_hours_utc": off_hours,
            "public_exposure_signal": pub_signal,
            "unique_regions_24h": unique_regions,
            "cross_service_count": cross_svc,
        }

    def score(self, event_id: str, event: dict[str, Any]) -> AnomalyResultSchema:
        features = self.extract_features(event)
        vec = np.array([[features[k] for k in FEATURE_NAMES]], dtype=np.float64)
        scaled = self._scaler.transform(vec)
        # decision_function > 0 is inlier, < 0 is outlier
        raw_df = float(self._model.decision_function(scaled)[0])
        # Smoothly map decision_function to [0.0, 1.0] anomaly score
        anomaly_score = round(1.0 / (1.0 + math.exp(raw_df * 6.0)), 4)

        signals: list[str] = []
        if features["event_frequency_1h"] >= 15:
            signals.append("elevated_event_frequency")
        if features["resource_access_deviation"] >= 2.5:
            signals.append("resource_access_deviation")
        if features["privilege_change_signal"] >= 1.0:
            signals.append("privilege_change_signal")
        if features["public_exposure_signal"] >= 1.0:
            signals.append("public_exposure_signal")
        if features["unique_regions_24h"] >= 3:
            signals.append("multi_region_activity")
        if features["off_hours_utc"] >= 1.0:
            signals.append("off_hours_activity")

        return AnomalyResultSchema(
            event_id=event_id,
            anomaly_score=anomaly_score,
            detector_name=self.detector_name,
            detector_version=self.detector_version,
            feature_references=features,
            detected_signals=signals,
            is_anomalous=anomaly_score >= 0.65,
            status="completed",
        )
