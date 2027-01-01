import io
import time
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

import main
from feature_engineering import MODEL_COLUMNS


class FakeAnomalyScorer:
    def score_dataframe(self, frame):
        return [{"anomaly_score": 0.0} for _ in range(len(frame))]


@pytest.fixture
def api_client(monkeypatch):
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
