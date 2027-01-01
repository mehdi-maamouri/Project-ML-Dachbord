from collections import Counter
import math
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

import main
from anomaly_detection import (
    CONTAMINATION,
    calculate_isolation_detector,
    get_isolation_detector,
)


client = TestClient(main.app)


def test_isolation_forest_scores_real_sample_and_thresholds():
    detector = get_isolation_detector()
    frame = pd.read_csv(Path(__file__).resolve().parent / "data" / "cidds_internal_sample.csv")
    bundle_columns = main.get_bundle()["columns"]
    results = detector.score_dataframe(frame[bundle_columns].iloc[:1000])

    statuses = Counter(record["anomaly_status"] for record in results)
    assert sum(statuses.values()) == 1000
    assert statuses["Normal"] > 0
    assert statuses["Anomalous"] > 0

    severities = {record["anomaly_severity"] for record in results}
    assert severities <= {"Low", "Elevated", "Medium", "High"}
    assert all(record["anomaly_score_normalized"] is not None for record in results)
    assert all(0 <= record["anomaly_score_normalized"] <= 1 for record in results)
    assert detector.threshold is not None
    assert isinstance(detector.threshold, float)
    assert math.isfinite(detector.threshold)
    assert CONTAMINATION == 0.05


def test_isolation_forest_cache_is_reused():
    calculate_isolation_detector.cache_clear()

    first = get_isolation_detector()
    misses_before = calculate_isolation_detector.cache_info().misses
    hits_before = calculate_isolation_detector.cache_info().hits

    second = get_isolation_detector()
    hits = calculate_isolation_detector.cache_info()

    assert first is second
    assert hits.misses == misses_before
    assert hits.hits == hits_before + 1


def test_anomaly_api_returns_real_historical_fallback():
    previous_pipeline = main.live_pipeline
    previous_historical = main.historical_detections
    main.live_pipeline = None
    main.historical_detections = []

    try:
        response = client.get("/api/anomalies?limit=20000")
        assert response.status_code == 200

        result = response.json()
        assert result["algorithm"] == "IsolationForest"
        assert result["contamination"] == 0.05
        assert result["training_rows"] == 14115
        assert result["historical_count"] == 17000
        assert result["count"] == 17000
        assert result["anomalous_count"] + result["normal_count"] == 17000

        first = result["anomalies"][0]
        assert first["source"] == "Historical CSV"
        assert first["anomaly_status"] in {"Normal", "Anomalous"}
        assert 0 <= first["anomaly_score_normalized"] <= 1
    finally:
        main.live_pipeline = previous_pipeline
        main.historical_detections = previous_historical
