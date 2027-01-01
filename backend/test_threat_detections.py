from fastapi.testclient import TestClient

import main


client = TestClient(main.app)


def test_detections_empty_state():
    previous_pipeline = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = []

    try:
        response = client.get("/api/detections?limit=100")
        assert response.status_code == 200

        result = response.json()
        assert result["count"] == 0
        assert result["live_count"] == 0
        assert result["historical_count"] == 0
        assert result["detections"] == []
    finally:
        main.live_pipeline = previous_pipeline
        main.historical_detections = previous_historical


def test_detections_returns_historical_source_and_fields():
    previous_pipeline = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = [{
        "id": "csv-1",
        "timestamp": "2026-12-29T22:00:00+00:00",
        "source": "Historical CSV",
        "source_ip": None,
        "destination_ip": None,
        "source_port": 443,
        "destination_port": 60225,
        "protocol": "TCP",
        "classification": "Attack",
        "attack_family": "dos",
        "confidence": 0.95,
        "attack_probability": 0.95,
        "family_confidence": 0.80,
        "filename": "sample.csv",
        "row": 1,
    }]

    try:
        response = client.get("/api/detections?limit=100")
        assert response.status_code == 200

        result = response.json()
        assert result["count"] == 1
        assert result["live_count"] == 0
        assert result["historical_count"] == 1
        assert result["detections"][0]["source"] == "Historical CSV"
        assert result["detections"][0]["classification"] == "Attack"
        assert result["detections"][0]["attack_family"] == "dos"
    finally:
        main.live_pipeline = previous_pipeline
        main.historical_detections = previous_historical


def test_detections_supports_large_historical_store_limit():
    previous_pipeline = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = [{
        "id": "csv-1",
        "timestamp": None,
        "source": "Historical CSV",
        "source_ip": None,
        "destination_ip": None,
        "source_port": 443,
        "destination_port": 60225,
        "protocol": "TCP",
        "classification": "Attack",
        "attack_family": "dos",
        "confidence": 0.95,
        "attack_probability": 0.95,
        "family_confidence": 0.80,
    }]

    try:
        response = client.get("/api/detections?limit=20000")
        assert response.status_code == 200
        record = response.json()["detections"][0]
        assert record["timestamp"] is None
        assert record["source_ip"] is None
        assert record["source"] == "Historical CSV"
    finally:
        main.live_pipeline = previous_pipeline
        main.historical_detections = previous_historical


def test_detections_rejects_invalid_limit():
    response = client.get("/api/detections?limit=0")
    assert response.status_code == 400
