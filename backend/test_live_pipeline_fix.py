import queue
import time

import pandas as pd
import pytest

from live_pipeline import LivePipeline
from live_behavioral_state import BehavioralState
from live_capture import LiveCapture
from feature_engineering import row_features, get_model_inputs
import joblib
from main import app, predict_dataframe
from fastapi.testclient import TestClient
from pathlib import Path


class DelayedFlushCapture:
    def __init__(self, row_count=2):
        self.completed_queue = queue.Queue()
        self.running = False
        self.row_count = row_count

    def start(self):
        self.running = True

    def stop(self):
        time.sleep(0.100)
        self.running = False
        for index in range(self.row_count):
            self.completed_queue.put({
                "Date first seen": pd.Timestamp("2026-12-29 12:00:00", tz="UTC") + pd.Timedelta(seconds=index),
                "Duration": 1.0,
                "Proto": "TCP",
                "Src IP Addr": "192.0.2.10",
                "Src Pt": 12345,
                "Dst IP Addr": "198.51.100.20",
                "Dst Pt": 443,
                "Packets": 5,
                "Bytes": 500,
                "Flows": 1,
                "Flags": "A.....",
                "Tos": 0,
            })

    def get_completed_flows(self, max_items=1000):
        records = []
        for _ in range(max_items):
            try:
                records.append(self.completed_queue.get_nowait())
            except queue.Empty:
                break
        return records

    def status(self):
        return {
            "running": self.running,
            "interface": 4,
            "active_flows": 0,
            "pending_flows": 0,
            "queued_flows": self.completed_queue.qsize(),
            "error": None,
            "flows_created": self.row_count,
            "flows_completed": self.row_count,
            "flows_released": self.row_count,
        }


def test_delayed_flush_is_drained_before_worker_exit():
    capture = DelayedFlushCapture(row_count=2)
    predicted_rows = []

    def predictor(frame):
        predicted_rows.extend(range(len(frame)))
        return [{"classification": "Normal"} for _ in range(len(frame))]

    pipeline = LivePipeline(predictor=predictor, capture=capture)
    assert pipeline.start() is True
    time.sleep(0.050)
    pipeline.stop()

    assert pipeline.stats["flows_received"] == 2
    assert pipeline.stats["flows_predicted"] >= 1
    assert pipeline.prediction_history
    assert capture.completed_queue.empty()


def test_all_queued_batches_are_drained_before_worker_exit():
    capture = DelayedFlushCapture(row_count=2505)

    pipeline = LivePipeline(
        predictor=lambda frame: [{"classification": "Normal"} for _ in range(len(frame))],
        capture=capture,
    )

    assert pipeline.start() is True
    time.sleep(0.050)
    pipeline.stop()

    assert capture.completed_queue.empty()
    assert sum(batch["count"] for batch in pipeline.prediction_history) == 2505


def test_equal_timestamp_batches_are_accepted():
    state = BehavioralState(allowed_lateness_seconds=0)
    timestamp = pd.Timestamp("2026-12-29 12:00:00", tz="UTC")

    row = {
        "Date first seen": timestamp,
        "Src IP Addr": "192.0.2.10",
        "Dst IP Addr": "198.51.100.20",
        "Dst Pt": 443,
    }

    first = state.process_batch(pd.DataFrame([row]))
    assert len(first) == 1

    second = state.process_batch(pd.DataFrame([row]))
    assert len(second) == 1


def test_genuinely_late_flow_is_rejected():
    state = BehavioralState(allowed_lateness_seconds=0)

    first = {
        "Date first seen": pd.Timestamp("2026-12-29 12:00:10", tz="UTC"),
        "Src IP Addr": "192.0.2.10",
        "Dst IP Addr": "198.51.100.20",
        "Dst Pt": 443,
    }
    state.process_batch(pd.DataFrame([first]))

    late = dict(first)
    late["Date first seen"] = pd.Timestamp("2026-12-29 12:00:09", tz="UTC")

    with pytest.raises(ValueError, match="late flow"):
        state.process_batch(pd.DataFrame([late]))


def test_short_capture_respects_chronological_buffer():
    capture = LiveCapture(interface=4)
    capture.max_packet_time = 100.0
    capture.pending_flows = [
        {"_event_time": 99.0, "Date first seen": "2026-12-29"},
        {"_event_time": 50.0, "Date first seen": "2026-12-29"},
    ]

    capture._release_safe_flows()

    assert capture.completed_queue.qsize() == 1
    assert len(capture.pending_flows) == 1


def test_live_capture_timestamps_include_utc_offset():
    assert LiveCapture._timestamp(0) == "1970-01-01T00:00:00.000000+00:00"


def test_live_api_retains_prediction_history_after_stop():
    import main

    capture = DelayedFlushCapture(row_count=2)
    pipeline = LivePipeline(
        predictor=lambda frame: [{
            "classification": "Normal",
            "attack_probability": 0.01,
            "confidence": 0.99,
            "attack_family": None,
            "family_confidence": None,
            "multiclass_prediction": None,
            "multiclass_confidence": None,
            "model_disagreement": False,
        } for _ in range(len(frame))],
        capture=capture,
    )

    previous = main.live_pipeline
    main.live_pipeline = pipeline
    pipeline.start()
    time.sleep(0.050)
    pipeline.stop()

    try:
        client = TestClient(app)
        response = client.get("/api/live/predictions")
        assert response.status_code == 200
        result = response.json()
        assert result["count"] >= 1
    finally:
        main.live_pipeline = previous


def test_real_released_flow_passes_feature_engineering_and_both_models():
    bundle = joblib.load(Path(__file__).resolve().parent / "final_models.joblib")
    behavioral = pd.DataFrame([{
        "Date first seen": pd.Timestamp("2026-12-29 12:00:00", tz="UTC"),
        "Duration": 1.0,
        "Proto": "TCP",
        "Src IP Addr": "192.0.2.10",
        "Src Pt": 12345,
        "Dst IP Addr": "198.51.100.20",
        "Dst Pt": 443,
        "Packets": 5,
        "Bytes": 500,
        "Flows": 1,
        "Flags": "A.....",
        "Tos": 0,
        "Src_FlowCount": 1,
        "Src_UniqueDstIP": 1,
        "Src_UniqueDstPt": 1,
        "Dst_FlowCount": 1,
        "Dst_UniqueSrcIP": 1,
        "Src_PortScanRatio": 1.0,
    }])

    model_inputs = get_model_inputs(row_features(behavioral.copy()))
    assert model_inputs.shape == (1, 33)

    results = predict_dataframe(model_inputs, bundle)
    assert len(results) == 1
    assert results[0]["classification"] in {"Normal", "Attack"}
