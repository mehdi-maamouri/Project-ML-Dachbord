from unittest.mock import patch

import pandas as pd

from fastapi.testclient import TestClient

import main
from geolocation import (
    classify_ip,
    clear_geolocation_cache,
    geolocate_ip,
)


client = TestClient(main.app)


def test_ip_classification_rejects_private_loopback_and_invalid():
    assert classify_ip("192.168.1.10")["eligible"] is False
    assert classify_ip("192.168.1.10")["reason"] == "private-or-reserved"
    assert classify_ip("127.0.0.1")["eligible"] is False
    assert classify_ip("127.0.0.1")["reason"] == "loopback"
    assert classify_ip("169.254.1.1")["eligible"] is False
    assert classify_ip("not-an-ip")["reason"] == "invalid"


def test_public_ip_eligibility_and_cached_provider_result():
    assert classify_ip("8.8.8.8")["eligible"] is True

    clear_geolocation_cache()
    first = geolocate_ip("8.8.8.8")
    second = geolocate_ip("8.8.8.8")

    assert first == second
    assert first["status"] in {"geolocated", "unknown", "unavailable"}


def test_threat_map_excludes_private_ips_and_aggregates_public_marker():
    previous_live = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = [
        {
            "id": "csv-public",
            "timestamp": "2026-12-29T20:00:00+00:00",
            "source": "Historical CSV",
            "source_ip": "8.8.8.8",
            "destination_ip": "192.168.1.10",
            "source_port": 443,
            "destination_port": 80,
            "protocol": "TCP",
            "classification": "Attack",
            "attack_family": "dos",
            "confidence": 0.95,
        },
        {
            "id": "csv-private",
            "timestamp": "2026-12-29T20:01:00+00:00",
            "source": "Historical CSV",
            "source_ip": "192.168.1.20",
            "destination_ip": "10.0.0.5",
            "source_port": 53,
            "destination_port": 53000,
            "protocol": "UDP",
            "classification": "Normal",
            "attack_family": None,
            "confidence": 0.99,
        },
    ]

    provider_result = {
        "ip": "8.8.8.8",
        "eligible": True,
        "status": "geolocated",
        "latitude": 37.3393939,
        "longitude": -121.8949553,
        "city": "San Jose",
        "region": "California",
        "country": "United States",
        "country_code": "US",
        "accuracy_type": "IP registration/network-estimated location",
        "provider": "ipwho.is",
    }

    try:
        with patch("main.geolocate_ip", return_value=provider_result):
            response = client.get(
                "/api/threat-map",
                params={"source": "All", "classification": "All", "attack_family": "All"},
            )

        assert response.status_code == 200
        result = response.json()
        assert result["provider"] == "ipwho.is"
        assert result["filtered_record_count"] == 2
        assert result["eligible_public_ip_count"] == 1
        assert result["excluded_ip_count"] >= 3
        assert result["marker_count"] == 1

        marker = result["markers"][0]
        assert marker["latitude"] == 37.3393939
        assert marker["longitude"] == -121.8949553
        assert marker["attack_count"] == 1
        assert marker["attack_families"] == {"dos": 1}
        assert marker["ip_addresses"] == ["8.8.8.8"]

        assert result["connection_count"] == 0
        assert result["failed_geolocation_count"] == 0
    finally:
        main.live_pipeline = previous_live
        main.historical_detections = previous_historical


def test_threat_map_adds_verified_connection_for_two_public_ips():
    previous_live = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = [{
        "id": "csv-connection",
        "timestamp": "2026-12-29T20:00:00+00:00",
        "source": "Historical CSV",
        "source_ip": "8.8.8.8",
        "destination_ip": "1.1.1.1",
        "classification": "Attack",
        "attack_family": "dos",
        "confidence": 0.95,
    }]

    def provider(address):
        if address == "8.8.8.8":
            return {"ip": address, "status": "geolocated", "latitude": 37.3393939, "longitude": -121.8949553}
        return {"ip": address, "status": "geolocated", "latitude": -33.8688, "longitude": 151.2093}

    try:
        with patch("main.geolocate_ip", side_effect=provider):
            response = client.get("/api/threat-map")

        assert response.status_code == 200
        result = response.json()
        assert result["marker_count"] == 2
        assert result["connection_count"] == 1
        assert result["connections"][0]["source_ip"] == "8.8.8.8"
        assert result["connections"][0]["destination_ip"] == "1.1.1.1"
        assert result["connections"][0]["classification"] == "Attack"
    finally:
        main.live_pipeline = previous_live
        main.historical_detections = previous_historical


def test_threat_map_handles_ungeolocated_public_ip():
    previous_live = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = [{
        "id": "csv-unresolved",
        "timestamp": "2026-12-29T20:00:00+00:00",
        "source": "Historical CSV",
        "source_ip": "1.1.1.1",
        "destination_ip": "192.168.1.10",
        "classification": "Normal",
        "attack_family": None,
        "confidence": 0.99,
    }]

    try:
        with patch("main.geolocate_ip", return_value={
            "ip": "1.1.1.1",
            "eligible": True,
            "status": "unavailable",
            "latitude": None,
            "longitude": None,
        }):
            response = client.get("/api/threat-map")
        assert response.status_code == 200
        result = response.json()
        assert result["filtered_record_count"] == 1
        assert result["eligible_public_ip_count"] == 1
        assert result["marker_count"] == 0
        assert result["connection_count"] == 0
        assert result["failed_geolocation_count"] == 1
    finally:
        main.live_pipeline = previous_live
        main.historical_detections = previous_historical


def test_threat_map_separates_live_and_historical_source_records():
    previous_live = main.live_pipeline
    previous_historical = main.historical_detections

    class MockLivePipeline:
        def get_predictions(self, max_batches=100):
            return [{
                "predictions": [{
                    "classification": "Attack",
                    "attack_family": "dos",
                    "confidence": 0.95,
                    "attack_probability": 0.95,
                    "family_confidence": 0.80,
                }],
                "flows": pd.DataFrame([{
                    "Date first seen": pd.Timestamp("2026-12-29T20:00:00Z"),
                    "Src IP Addr": "8.8.8.8",
                    "Dst IP Addr": "1.1.1.1",
                    "Src Pt": 12345,
                    "Dst Pt": 443,
                    "Proto": "TCP",
                }]),
            }]

    main.live_pipeline = MockLivePipeline()
    main.historical_detections = [{
        "id": "csv-live-separation",
        "timestamp": "2026-12-29T19:00:00+00:00",
        "source": "Historical CSV",
        "source_ip": "1.1.1.1",
        "destination_ip": "8.8.8.8",
        "classification": "Normal",
        "attack_family": None,
        "confidence": 0.99,
    }]

    provider = lambda address: {
        "ip": address,
        "status": "geolocated",
        "latitude": 37.3393939,
        "longitude": -121.8949553,
        "city": "San Jose",
        "region": "California",
        "country": "United States",
    }

    try:
        with patch("main.geolocate_ip", side_effect=provider):
            live_response = client.get("/api/threat-map", params={"source": "Live Capture"})
            historical_response = client.get("/api/threat-map", params={"source": "Historical CSV"})

        assert live_response.status_code == 200
        assert historical_response.status_code == 200
        assert live_response.json()["filtered_record_count"] == 1
        assert live_response.json()["markers"][0]["attack_count"] == 1
        assert historical_response.json()["filtered_record_count"] == 1
        assert historical_response.json()["markers"][0]["normal_count"] == 1
    finally:
        main.live_pipeline = previous_live
        main.historical_detections = previous_historical


def test_threat_map_pages_live_records_for_explicit_data_source():
    previous_live = main.live_pipeline

    class MockLivePipeline:
        def get_predictions(self, max_batches=100):
            return [{
                "predictions": [{
                    "classification": "Attack",
                    "attack_family": "dos",
                    "confidence": 0.95,
                    "attack_probability": 0.95,
                    "family_confidence": 0.80,
                }],
                "flows": pd.DataFrame([{
                    "Date first seen": pd.Timestamp("2026-12-29T20:00:00Z"),
                    "Src IP Addr": "8.8.8.8",
                    "Dst IP Addr": "1.1.1.1",
                    "Src Pt": 12345,
                    "Dst Pt": 443,
                    "Proto": "TCP",
                }]),
            }]

    main.live_pipeline = MockLivePipeline()
    try:
        with patch("main.geolocate_ip", return_value={
            "ip": "8.8.8.8",
            "status": "geolocated",
            "latitude": 37.3393939,
            "longitude": -121.8949553,
        }):
            response = client.get(
                "/api/threat-map",
                params={"data_source": "Live Monitoring"},
            )

        assert response.status_code == 200
        assert response.json()["filtered_record_count"] == 1
        assert response.json()["markers"][0]["attack_count"] == 1
    finally:
        main.live_pipeline = previous_live


def test_threat_map_empty_history_has_distinct_empty_counts():
    previous_live = main.live_pipeline
    previous_historical = main.historical_detections

    main.live_pipeline = None
    main.historical_detections = []

    try:
        response = client.get("/api/threat-map")
        assert response.status_code == 200
        result = response.json()
        assert result["filtered_record_count"] == 0
        assert result["eligible_public_ip_count"] == 0
        assert result["marker_count"] == 0
        assert result["connection_count"] == 0
        assert result["markers"] == []
        assert result["connections"] == []
    finally:
        main.live_pipeline = previous_live
        main.historical_detections = previous_historical
