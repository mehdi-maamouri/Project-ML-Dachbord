
import queue
import threading

import pandas as pd

from live_capture import LiveCapture
from live_behavioral_state import BehavioralState
from feature_engineering import row_features, get_model_inputs


class LivePipeline:
    """
    Connects live packet capture to CyberShield's existing
    behavioral feature engineering and ML prediction pipeline.

    predictor:
        A callback accepting a DataFrame containing exactly
        the 33 model features.
    """

    def __init__(
        self,
        predictor,
        anomaly_scorer=None,
        interface=4,
        capture=None,
    ):
        self.capture = capture or LiveCapture(interface=interface)

        # Capture releases flows in chronological order.
        # Therefore no additional lateness is needed here.
        self.behavior = BehavioralState(
            allowed_lateness_seconds=0
        )

        self.predictor = predictor
        self.anomaly_scorer = anomaly_scorer

        self.prediction_queue = queue.Queue()
        self.prediction_history = []
        self.prediction_history_batch_limit = 1000

        self.running = False
        self.error = None

        self.worker = None
        self.stop_event = threading.Event()

        self.lock = threading.RLock()

        self.stats = {
            "flows_received": 0,
            "flows_buffered": 0,
            "flows_rejected": 0,
            "flows_engineered": 0,
            "flows_predicted": 0,
            "prediction_errors": 0,
            "anomaly_errors": 0,
        }

    def start(self):
        with self.lock:
            if self.running:
                return False

            self.stop_event.clear()
            self.error = None
            self.running = True

        try:
            self.capture.start()

            self.worker = threading.Thread(
                target=self._worker_loop,
                daemon=True,
                name="CyberShieldLivePipeline",
            )

            self.worker.start()

            return True

        except Exception:
            with self.lock:
                self.running = False
            raise

    def _process_records(self, records):
        if not records:
            return

        self.stats["flows_received"] += len(records)

        raw = pd.DataFrame(records)

        # Update the persistent behavioral state.
        try:
            behavioral = self.behavior.process_batch(raw)
        except ValueError as exc:
            if "late flow" in str(exc).lower():
                rejected = sum(
                    pd.to_datetime(raw["Date first seen"], errors="coerce")
                    < self.behavior.last_emitted_time
                ) if "Date first seen" in raw else len(raw)
                self.stats["flows_rejected"] += int(rejected)
                self.error = str(exc)
                return
            if "invalid timestamp" in str(exc).lower() or "missing required columns" in str(exc).lower():
                self.stats["flows_rejected"] += len(raw)
                self.error = str(exc)
                return
            raise

        if behavioral.empty:
            self.stats["flows_buffered"] += len(raw)
            return

        # Generate the remaining notebook features.
        engineered = row_features(behavioral.copy())

        # Select exactly the trained model's 33 inputs.
        model_inputs = get_model_inputs(engineered)

        if model_inputs.shape[1] != 33:
            raise ValueError(
                f"Expected 33 model features, "
                f"received {model_inputs.shape[1]}"
            )

        self.stats["flows_engineered"] += len(model_inputs)

        # Use the existing model prediction implementation.
        try:
            predictions = self.predictor(model_inputs)
        except Exception as exc:
            self.stats["prediction_errors"] += len(model_inputs)
            self.error = f"Prediction failed: {exc}"
            return

        try:
            anomaly_results = (
                self.anomaly_scorer(model_inputs)
                if self.anomaly_scorer is not None
                else None
            )
        except Exception as exc:
            self.stats["anomaly_errors"] += len(model_inputs)
            anomaly_results = None

        self.stats["flows_predicted"] += len(model_inputs)

        batch = {
            "predictions": predictions,
            "anomalies": anomaly_results,
            "flows": engineered,
            "count": len(model_inputs),
        }
        self.prediction_queue.put(batch)
        self.prediction_history.append(batch)
        if len(self.prediction_history) > self.prediction_history_batch_limit:
            self.prediction_history = self.prediction_history[-self.prediction_history_batch_limit:]

    def _worker_loop(self):
        try:
            while not self.stop_event.is_set():
                records = self.capture.get_completed_flows(
                    max_items=1000
                )

                if records:
                    self._process_records(records)
                else:
                    self.stop_event.wait(0.1)

            # Capture is stopped first, so all remaining released flows
            # are now available. Drain the entire capture queue.
            while True:
                records = self.capture.get_completed_flows(
                    max_items=1000
                )

                if not records:
                    break

                self._process_records(records)

            # Flush any remaining behavioral history.
            remaining = self.behavior.flush()

            if not remaining.empty:
                engineered = row_features(remaining.copy())
                model_inputs = get_model_inputs(engineered)

                try:
                    predictions = self.predictor(model_inputs)
                except Exception as exc:
                    self.stats["prediction_errors"] += len(model_inputs)
                    self.error = f"Prediction failed: {exc}"
                    return

                try:
                    anomaly_results = (
                        self.anomaly_scorer(model_inputs)
                        if self.anomaly_scorer is not None
                        else None
                    )
                except Exception as exc:
                    self.stats["anomaly_errors"] += len(model_inputs)
                    anomaly_results = None

                self.stats["flows_engineered"] += len(model_inputs)
                self.stats["flows_predicted"] += len(model_inputs)

                batch = {
                    "predictions": predictions,
                    "anomalies": anomaly_results,
                    "flows": engineered,
                    "count": len(model_inputs),
                }
                self.prediction_queue.put(batch)
                self.prediction_history.append(batch)
                if len(self.prediction_history) > self.prediction_history_batch_limit:
                    self.prediction_history = self.prediction_history[-self.prediction_history_batch_limit:]

        except Exception as exc:
            self.error = str(exc)
            self.stats["prediction_errors"] += 1

        finally:
            with self.lock:
                self.running = False

    def stop(self):
        # Stop capture and complete its flush before signalling the
        # prediction worker, otherwise released flows can reach an empty queue.
        self.capture.stop()

        self.stop_event.set()

        if self.worker:
            self.worker.join(timeout=30)

            if self.worker.is_alive():
                self.error = "Live pipeline worker did not finish within 30 seconds."

    def get_predictions(self, max_batches=100):
        while True:
            try:
                self.prediction_queue.get_nowait()
            except queue.Empty:
                break
        return list(self.prediction_history[-max_batches:])

    def status(self):
        with self.lock:
            return {
                "running": self.running,
                "error": self.error,
                "capture": self.capture.status(),
                "pipeline": dict(self.stats),
                "flows_pending": len(self.behavior.pending),
                "flows_rejected": self.stats["flows_rejected"],
                "prediction_queue_remaining": self.prediction_queue.qsize(),
                "prediction_history_count": sum(
                    batch.get("count", len(batch.get("predictions", [])))
                    for batch in self.prediction_history
                ),
                "prediction_batches": self.prediction_queue.qsize(),
            }
