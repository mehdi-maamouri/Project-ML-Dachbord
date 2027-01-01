import pytest
from fastapi.testclient import TestClient

import main


client = TestClient(main.app)


def test_report_preview_uses_real_detection_data():
    previous = main.historical_detections
    main.historical_detections = [
        {
            "id": "csv-1",
            "timestamp": "2026-12-29T20:00:00+00:00",
            "source": "Historical CSV",
            "source_ip": None,
            "destination_ip": None,
            "source_port": 443,
            "destination_port": 80,
            "protocol": "TCP",
            "classification": "Attack",
            "attack_family": "dos",
            "confidence": 0.95,
            "attack_probability": 0.95,
            "family_confidence": 0.80,
        },
        {
            "id": "csv-2",
            "timestamp": "2026-12-29T20:01:00+00:00",
            "source": "Historical CSV",
            "source_ip": None,
            "destination_ip": None,
            "source_port": 53,
            "destination_port": 53000,
            "protocol": "UDP",
            "classification": "Normal",
            "attack_family": None,
            "confidence": 0.99,
            "attack_probability": 0.01,
            "family_confidence": None,
        },
    ]

    try:
        response = client.post("/api/reports/preview", json={
            "report_type": "Security Overview Report",
            "source": "Historical CSV",
            "start_time": None,
            "end_time": None,
            "attack_family": "All",
            "anomaly_status": "All",
        })
        assert response.status_code == 200

        payload = response.json()
        assert payload["statistics"]["total_records"] == 2
        assert payload["statistics"]["attacks"] == 1
        assert payload["statistics"]["normal"] == 1
        assert payload["statistics"]["attack_percentage"] == 50.0
    finally:
        main.historical_detections = previous


def test_attack_report_csv_export_has_real_header_and_rows():
    previous = main.historical_detections
    main.historical_detections = [
        {
            "id": "csv-1",
            "timestamp": "2026-12-29T20:00:00+00:00",
            "source": "Historical CSV",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "source_port": 443,
            "destination_port": 80,
            "protocol": "TCP",
            "classification": "Attack",
            "attack_family": "dos",
            "confidence": 0.95,
            "attack_probability": 0.95,
            "family_confidence": 0.80,
        }
    ]

    try:
        response = client.post("/api/reports/export", json={
            "report_type": "Attack Detection Report",
            "source": "Historical CSV",
            "start_time": None,
            "end_time": None,
            "attack_family": "All",
            "anomaly_status": "All",
            "format": "CSV",
        })
        assert response.status_code == 200
        content = response.content.decode("utf-8-sig")
        assert "timestamp" in content
        assert "source_ip" in content
        assert "classification" in content
        assert "dos" in content
    finally:
        main.historical_detections = previous


def test_model_performance_pdf_export_is_valid_pdf_and_recorded():
    response = client.post("/api/reports/export", json={
        "report_type": "Model Performance Report",
        "source": "All",
        "start_time": None,
        "end_time": None,
        "attack_family": "All",
        "anomaly_status": "All",
        "format": "PDF",
    })
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF-")

    history = client.get("/api/reports/history")
    assert history.status_code == 200
    assert history.json()["count"] >= 1
    assert any(item["export_format"] == "PDF" for item in history.json()["reports"])


def test_empty_attack_export_is_rejected():
    previous = main.historical_detections
    main.live_pipeline = None
    main.historical_detections = []

    try:
        response = client.post("/api/reports/export", json={
            "report_type": "Attack Detection Report",
            "source": "All",
            "start_time": None,
            "end_time": None,
            "attack_family": "All",
            "anomaly_status": "All",
            "format": "CSV",
        })
        assert response.status_code == 422
    finally:
        main.historical_detections = previous
