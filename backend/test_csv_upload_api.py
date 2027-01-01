import io
import time
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

import main
from csv_analysis_store import CsvAnalysisStore
from feature_engineering import MODEL_COLUMNS


class FakeAnomalyScorer:
    def score_dataframe(self, frame):
        return [{"anomaly_score": 0.0} for _ in range(len(frame))]


@pytest.fixture
def api_client(monkeypatch, tmp_path):
    observed_batches = []

    def predict_dataframe(frame, model_bundle):
        assert model_bundle["columns"] == MODEL_COLUMNS
        assert list(frame.columns) == MODEL_COLUMNS
        observed_batches.append(frame.copy())
        results = []
        for _, row in frame.iterrows():
            attack = int(row["Src_FlowCount"] or 0) % 2 == 0
            results.append({
                "classification": "Attack" if attack else "Normal",
                "attack_family": "Probe" if attack else None,
                "confidence": 0.9,
                "attack_probability": 0.9 if attack else 0.1,
                "family_confidence": 0.8 if attack else None,
            })
        return results

    monkeypatch.setattr(
        main,
        "get_bundle",
        lambda: {"binary": object(), "columns": MODEL_COLUMNS},
    )
    monkeypatch.setattr(main, "predict_dataframe", predict_dataframe)
    monkeypatch.setattr(
        main,
        "get_isolation_detector",
        lambda: FakeAnomalyScorer(),
    )
    monkeypatch.setattr(
        main,
        "csv_analysis_store",
        CsvAnalysisStore(tmp_path / "csv-analyses.sqlite3"),
    )
    monkeypatch.setattr(main, "historical_detections", [])
    with TestClient(main.app) as client:
        yield client, observed_batches


def _raw_csv(rows):
    frame = pd.DataFrame(rows)
    output = io.StringIO()
    frame.to_csv(output, index=False)
    return output.getvalue().encode("utf-8")


def _raw_rows():
    timestamps = [
        "2026-12-27 20:06:30",
        "2026-12-27 20:06:10",
        "2026-12-27 20:06:40",
        "2026-12-27 20:06:20",
        "2026-12-27 20:06:50",
    ]
    return [
        {
            "Date first seen": timestamp,
            "Duration": "1.0",
            "Proto": "TCP",
            "Src IP Addr": "192.168.1.10",
            "Src Pt": str(50000 + index),
            "Dst IP Addr": f"8.8.8.{index + 1}",
            "Dst Pt": str(80 + index),
            "Packets": "10",
            "Bytes": "1200",
            "Flows": "1",
            "Flags": "AP",
            "Tos": "0",
            "class": "normal" if index % 2 == 0 else "attacker",
            "attackType": "---" if index % 2 == 0 else "probe",
            "attackID": str(index),
            "attackDescription": "kept outside model inputs",
        }
        for index, timestamp in enumerate(timestamps)
    ]


def _poll_job(client, job_id):
    for _ in range(250):
        response = client.get(f"/api/predict/csv/jobs/{job_id}")
        assert response.status_code == 200
        job = response.json()
        if job["status"] in {"completed", "failed"}:
            return job
        time.sleep(0.02)
    pytest.fail("CSV processing job did not finish in time.")


def test_map_candidates_deduplicates_same_ip_within_a_detection(
    tmp_path,
    monkeypatch,
):
    store = CsvAnalysisStore(tmp_path / "csv-analyses.sqlite3")
    analysis_id = "map-analysis"
    store.create(analysis_id, "map.csv")
    store.insert_detections(analysis_id, [
        {
            "row": 1,
            "timestamp": "2026-12-27T20:06:30",
            "source_ip": "8.8.8.8",
            "destination_ip": "8.8.8.8",
            "classification": "Attack",
            "attack_family": "Probe",
        },
        {
            "row": 2,
            "timestamp": "2026-12-27T20:06:40",
            "source_ip": "8.8.8.8",
            "destination_ip": "1.1.1.1",
            "classification": "Normal",
        },
    ])
    store.complete(analysis_id, {
        "format": "Pre-engineered",
        "total_rows": 2,
        "attack_count": 1,
        "normal_count": 1,
        "attack_family_distribution": {"Probe": 1},
    })

    candidates = store.map_candidates(analysis_id)
    by_ip = {item["ip"]: item for item in candidates["candidates"]}

    assert candidates["filtered_record_count"] == 2
    assert by_ip["8.8.8.8"]["count"] == 2
    assert by_ip["8.8.8.8"]["attack_count"] == 1
    assert by_ip["8.8.8.8"]["normal_count"] == 1
    assert by_ip["8.8.8.8"]["destination_ip_count"] == 1
    assert by_ip["1.1.1.1"]["count"] == 1
    assert by_ip["1.1.1.1"]["destination_ip_count"] == 1

    reloaded_store = CsvAnalysisStore(store.path)
    monkeypatch.setattr(
        reloaded_store,
        "_where",
        lambda *args, **kwargs: pytest.fail(
            "Completed map candidates should load from persistent cache."
        ),
    )
    assert reloaded_store.map_candidates(analysis_id) == candidates
    assert "map_candidates_cache" not in reloaded_store.get(analysis_id)


def test_anomaly_summary_uses_persisted_scores_and_is_cached(tmp_path):
    store = CsvAnalysisStore(tmp_path / "csv-analyses.sqlite3")
    analysis_id = "anomaly-analysis"
    store.create(analysis_id, "anomaly.csv")
    store.insert_detections(analysis_id, [
        {
            "row": 1,
            "timestamp": "2026-12-27T20:06:30",
            "anomaly_status": "Anomalous",
            "anomaly_score_normalized": 0.9,
        },
        {
            "row": 2,
            "timestamp": "2026-12-27T20:06:40",
            "anomaly_status": "Normal",
            "anomaly_score_normalized": 0.3,
        },
    ])
    store.complete(analysis_id, {
        "format": "Pre-engineered",
        "total_rows": 2,
        "attack_count": 1,
        "normal_count": 1,
    })

    summary = store.anomaly_summary(analysis_id)

    assert summary == {
        "analysis_id": analysis_id,
        "total_records": 2,
        "anomalous_count": 1,
        "normal_count": 1,
        "unscored_count": 0,
        "anomaly_percentage": 50.0,
        "average_score": 0.6,
    }
    assert store.anomaly_summary(analysis_id) == summary
    assert store.get(analysis_id)["anomaly_summary"] == {
        key: value for key, value in summary.items() if key != "analysis_id"
    }


def test_csv_threat_map_counts_public_ips_when_geolocation_fails(api_client, monkeypatch):
    client, _ = api_client
    store = main.csv_analysis_store
    analysis_id = "map-geolocation-failure"
    store.create(analysis_id, "map.csv")
    store.insert_detections(analysis_id, [{
        "row": 1,
        "timestamp": "2026-12-27T20:06:30",
        "source_ip": "8.8.8.8",
        "destination_ip": "192.168.1.10",
        "classification": "Attack",
        "attack_family": "Probe",
    }])
    store.complete(analysis_id, {
        "format": "Pre-engineered",
        "total_rows": 1,
        "attack_count": 1,
        "normal_count": 0,
    })
    monkeypatch.setattr(main, "geolocate_ip", lambda address: {
        "ip": address,
        "eligible": True,
        "status": "unavailable",
        "latitude": None,
        "longitude": None,
    })

    response = client.get(
        "/api/threat-map",
        params={
            "data_source": "CSV Analysis",
            "analysis_id": analysis_id,
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["candidate_ip_count"] == 2
    assert result["eligible_public_ip_count"] == 1
    assert result["failed_geolocation_count"] == 1
    assert result["marker_count"] == 0


def test_preengineered_upload_keeps_prediction_mode(api_client):
    client, observed_batches = api_client
    data = {column: [0, 0] for column in MODEL_COLUMNS}
    data["Proto"] = ["TCP", "UDP"]
    data["Flags"] = ["AP", "S"]
    data["attackType"] = ["---", "probe"]
    content = io.StringIO()
    pd.DataFrame(data).to_csv(content, index=False)

    response = client.post(
        "/api/predict/csv",
        files={"file": ("prepared.csv", content.getvalue(), "text/csv")},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["format"] == "Pre-engineered"
    assert result["total_rows"] == 2
    assert result["engineered_records"] == 0
    assert result["actual_attack_type_distribution"] == {
        "---": 1,
        "probe": 1,
    }
    assert len(observed_batches) == 1
    assert list(observed_batches[0].columns) == MODEL_COLUMNS


def test_raw_job_sorts_globally_and_carries_behavior_across_batches(
    api_client,
    monkeypatch,
):
    client, observed_batches = api_client
    monkeypatch.setattr(main, "BATCH_SIZE", 2)

    response = client.post(
        "/api/predict/csv/jobs",
        files={
            "file": (
                "raw.csv",
                _raw_csv(_raw_rows()),
                "text/csv",
            )
        },
    )
    assert response.status_code == 202
    job = _poll_job(client, response.json()["job_id"])

    assert job["status"] == "completed"
    result = job["result"]
    assert result["format"] == "Raw CIDDS-001"
    assert result["original_row_count"] == 5
    assert result["engineered_records"] == 5
    assert result["rejected_records"] == 0
    assert job["feature_engineering_progress"]["processed"] == 5
    assert job["feature_engineering_progress"]["total"] == 5
    assert job["prediction_progress"]["processed"] == 5
    assert [sample["row"] for sample in result["sample_predictions"]] == [
        2, 4, 1, 3, 5
    ]
    assert [
        count
        for batch in observed_batches
        for count in batch["Src_FlowCount"].tolist()
    ] == [1, 2, 3, 4, 5]
    assert result["actual_class_distribution"] == {
        "attacker": 2,
        "normal": 3,
    }
    assert main.historical_detections[0]["timestamp"] == "2026-12-27T20:06:10"
    assert main.historical_detections[0]["source_ip"] == "192.168.1.10"
    assert "class" not in observed_batches[0].columns
    assert result["attack_count"] == 2
    assert result["normal_count"] == 3
    assert result["analysis_id"] == response.json()["analysis_id"]

    session = client.get(
        f"/api/csv/analyses/{result['analysis_id']}"
    ).json()
    assert session["status"] == "completed"
    assert session["total_records"] == 5
    assert session["attack_count"] == 2
    assert session["normal_count"] == 3
    assert session["attack_family_distribution"] == {"Probe": 2}

    anomaly_summary = client.get(
        f"/api/csv/analyses/{result['analysis_id']}/anomaly-summary"
    ).json()
    assert anomaly_summary["total_records"] == 5
    assert anomaly_summary["unscored_count"] == 5

    page = client.get(
        f"/api/csv/analyses/{result['analysis_id']}/detections",
        params={"page": 2, "page_size": 2},
    ).json()
    assert page["total"] == 5
    assert page["page"] == 2
    assert len(page["detections"]) == 2
    assert page["detections"][0]["source_ip"] == "192.168.1.10"

    aggregates = client.get(
        f"/api/csv/analyses/{result['analysis_id']}/aggregates"
    ).json()
    assert aggregates["total_records"] == 5
    assert aggregates["attack_count"] == 2
    assert aggregates["normal_count"] == 3

    def unexpected_aggregate_query(*args, **kwargs):
        pytest.fail("Unfiltered paginated detections should use saved session totals.")

    monkeypatch.setattr(
        main.csv_analysis_store,
        "aggregates",
        unexpected_aggregate_query,
    )
    overview_detections = client.get(
        "/api/detections",
        params={
            "analysis_id": result["analysis_id"],
            "data_source": "CSV Analysis",
            "page_size": 2,
        },
    ).json()
    assert overview_detections["count"] == 5
    assert overview_detections["attack_count"] == 2
    assert overview_detections["normal_count"] == 3
    assert overview_detections["attack_family_distribution"] == {"Probe": 2}
    assert len(overview_detections["detections"]) == 2

    attack_detections = client.get(
        "/api/detections",
        params={
            "analysis_id": result["analysis_id"],
            "data_source": "CSV Analysis",
            "classification": "Attack",
            "page_size": 2,
        },
    ).json()
    assert attack_detections["count"] == 2
    assert attack_detections["attack_count"] == 2
    assert attack_detections["normal_count"] == 0
    assert all(
        item["classification"] == "Attack"
        for item in attack_detections["detections"]
    )

    database_path = main.csv_analysis_store.path
    monkeypatch.setattr(
        main,
        "csv_analysis_store",
        CsvAnalysisStore(database_path),
    )
    restored = client.get(
        f"/api/csv/analyses/{result['analysis_id']}"
    ).json()
    assert restored["filename"] == "raw.csv"
    assert restored["total_records"] == 5
    main.csv_jobs.pop(result["analysis_id"], None)
    restored_job = client.get(
        f"/api/predict/csv/jobs/{result['analysis_id']}"
    ).json()
    assert restored_job["status"] == "completed"
    assert restored_job["result"]["analysis_id"] == result["analysis_id"]


def test_raw_job_reports_rejected_timestamps_and_imputable_values(api_client):
    client, _ = api_client
    rows = _raw_rows()[:3]
    rows[0]["Duration"] = "not-a-number"
    rows[1]["Date first seen"] = "not-a-timestamp"

    response = client.post(
        "/api/predict/csv/jobs",
        files={
            "file": (
                "invalid-raw.csv",
                _raw_csv(rows),
                "text/csv",
            )
        },
    )
    assert response.status_code == 202
    job = _poll_job(client, response.json()["job_id"])

    assert job["status"] == "completed"
    result = job["result"]
    assert result["original_row_count"] == 3
    assert result["total_rows"] == 2
    assert result["rejected_records"] == 1
    assert result["invalid_records"] == 1
    assert result["rejection_reasons"] == {
        "Invalid or missing Date first seen": 1
    }
    assert result["invalid_reasons"]["Duration"] == 1
    assert result["invalid_feature_records"] >= 1
    assert result["invalid_feature_reasons"]["Duration"] >= 1
    assert not list(Path(main.CSV_JOB_ROOT).glob("csv-stage-*"))


def test_csv_and_live_records_remain_distinct_and_reports_use_session(api_client, monkeypatch):
    client, _ = api_client
    response = client.post(
        "/api/predict/csv/jobs",
        files={"file": ("session.csv", _raw_csv(_raw_rows()), "text/csv")},
    )
    job = _poll_job(client, response.json()["job_id"])
    analysis_id = job["analysis_id"]

    class FakeLivePipeline:
        def get_predictions(self, max_batches):
            return [{
                "predictions": [{
                    "classification": "Attack",
                    "attack_family": "LiveFamily",
                    "confidence": 0.95,
                    "attack_probability": 0.95,
                    "family_confidence": 0.9,
                }],
                "flows": pd.DataFrame([{
                    "Date first seen": "2026-12-27T21:00:00",
                    "Src IP Addr": "10.0.0.2",
                    "Dst IP Addr": "10.0.0.3",
                    "Src Pt": 1234,
                    "Dst Pt": 443,
                    "Proto": "TCP",
                }]),
                "anomalies": [{}],
            }]

    monkeypatch.setattr(main, "live_pipeline", FakeLivePipeline())
    combined = client.get(
        "/api/detections",
        params={
            "analysis_id": analysis_id,
            "data_source": "Combined",
            "page": 1,
            "page_size": 20,
        },
    ).json()
    assert combined["count"] == 6
    assert combined["live_count"] == 1
    assert combined["historical_count"] == 5
    assert {item["source"] for item in combined["detections"]} == {
        "Live Capture",
        "Historical CSV",
    }

    csv_only = client.get(
        "/api/detections",
        params={
            "analysis_id": analysis_id,
            "data_source": "CSV Analysis",
            "page_size": 20,
        },
    ).json()
    assert csv_only["count"] == 5
    assert {item["source"] for item in csv_only["detections"]} == {"Historical CSV"}

    map_data = client.get(
        "/api/threat-map",
        params={
            "analysis_id": analysis_id,
            "data_source": "CSV Analysis",
        },
    ).json()
    assert map_data["filtered_record_count"] == 5
    assert all(
        "10.0.0.2" not in marker["ip_addresses"]
        for marker in map_data["markers"]
    )

    report = client.post(
        "/api/reports/preview",
        json={
            "report_type": "Attack Detection Report",
            "source": "CSV Analysis",
            "analysis_id": analysis_id,
        },
    ).json()
    assert report["source"] == "CSV Analysis"
    assert report["statistics"]["total_records"] == 2
    assert report["statistics"]["attacks"] == 2
    assert all(item["source"] == "Historical CSV" for item in report["records"])

    exported = client.post(
        "/api/reports/export",
        json={
            "report_type": "Attack Detection Report",
            "source": "CSV Analysis",
            "analysis_id": analysis_id,
            "format": "CSV",
        },
    )
    assert exported.status_code == 200
    assert len(exported.text.splitlines()) == 3

    oversized_page = client.get(
        f"/api/csv/analyses/{analysis_id}/detections",
        params={"page_size": 501},
    )
    assert oversized_page.status_code == 400


def test_failed_csv_session_retains_processing_error(api_client):
    client, _ = api_client
    response = client.post(
        "/api/predict/csv/jobs",
        files={"file": ("unsupported.csv", b"unrelated,column\nx,y\n", "text/csv")},
    )
    job = _poll_job(client, response.json()["job_id"])
    assert job["status"] == "failed"

    session = client.get(
        f"/api/csv/analyses/{response.json()['analysis_id']}"
    ).json()
    assert session["status"] == "failed"
    assert "match neither" in session["errors"][-1]


def test_analysis_history_is_paginated_filterable_and_summarized(api_client):
    client, _ = api_client
    store = main.csv_analysis_store
    store.create("completed-analysis", "alpha.csv")
    store.complete("completed-analysis", {
        "format": "Pre-engineered",
        "total_rows": 3,
        "attack_count": 1,
        "normal_count": 2,
        "processing_seconds": 0.25,
    })
    store.create("failed-analysis", "beta.csv")
    store.fail("failed-analysis", "invalid columns")
    store.create("queued-analysis", "gamma.csv")

    history = client.get(
        "/api/csv/analyses",
        params={"page": 1, "page_size": 1},
    ).json()
    assert history["count"] == 3
    assert len(history["analyses"]) == 1
    assert history["summary"] == {
        "analysis_count": 3,
        "completed_count": 1,
        "failed_count": 1,
        "processing_count": 1,
        "total_records": 3,
        "attack_count": 1,
        "normal_count": 2,
    }

    completed = client.get(
        "/api/csv/analyses",
        params={"search": "alpha", "status": "completed"},
    ).json()["analyses"][0]
    assert completed["filename"] == "alpha.csv"
    assert completed["completed_at"]
    assert completed["processing_duration_seconds"] == 0.25
    assert completed["format"] == "Pre-engineered"

    failed = client.get(
        "/api/csv/analyses",
        params={"search": "failed-analysis", "status": "failed"},
    ).json()
    assert failed["count"] == 1
    assert failed["analyses"][0]["errors"] == ["invalid columns"]

    processing = client.get(
        "/api/csv/analyses",
        params={"status": "processing"},
    ).json()
    assert processing["count"] == 1
    assert processing["analyses"][0]["status"] == "queued"

    created_date = completed["created_at"][:10]
    date_filtered = client.get(
        "/api/csv/analyses",
        params={"start_date": created_date, "end_date": created_date},
    ).json()
    assert date_filtered["count"] == 3
    assert client.get(
        "/api/csv/analyses",
        params={"page_size": 501},
    ).status_code == 400
    assert client.get(
        "/api/csv/analyses",
        params={"status": "unknown"},
    ).status_code == 400


def test_deleting_csv_analysis_cascades_only_its_records(api_client, monkeypatch):
    client, _ = api_client
    store = main.csv_analysis_store
    store.create("delete-me", "delete.csv")
    store.complete("delete-me", {
        "format": "Raw CIDDS-001",
        "total_rows": 1,
        "attack_count": 1,
        "normal_count": 0,
    })
    store.insert_detections("delete-me", [{
        "row": 1,
        "timestamp": "2026-12-27T20:06:01",
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "classification": "Attack",
    }])
    store.create("active-analysis", "active.csv")

    class FakeLivePipeline:
        def get_predictions(self, max_batches):
            return [{
                "predictions": [{
                    "classification": "Normal",
                    "attack_family": None,
                    "confidence": 0.99,
                    "attack_probability": 0.01,
                    "family_confidence": None,
                }],
                "flows": pd.DataFrame([{
                    "Date first seen": "2026-12-27T21:00:00",
                    "Src IP Addr": "10.0.0.2",
                    "Dst IP Addr": "10.0.0.3",
                    "Src Pt": 1234,
                    "Dst Pt": 443,
                    "Proto": "TCP",
                }]),
            }]

    monkeypatch.setattr(main, "live_pipeline", FakeLivePipeline())
    assert client.delete("/api/csv/analyses/active-analysis").status_code == 409
    deleted = client.delete("/api/csv/analyses/delete-me")
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True, "analysis_id": "delete-me"}
    assert client.get("/api/csv/analyses/delete-me").status_code == 404

    with store._connection() as connection:
        remaining_detections = connection.execute(
            "SELECT COUNT(*) FROM csv_analysis_detections WHERE analysis_id = ?",
            ("delete-me",),
        ).fetchone()[0]
    assert remaining_detections == 0

    live = client.get(
        "/api/detections",
        params={"data_source": "Live Monitoring", "page_size": 20},
    ).json()
    assert live["count"] == 1
    assert live["detections"][0]["source"] == "Live Capture"
