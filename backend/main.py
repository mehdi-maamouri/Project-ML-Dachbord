
import asyncio
import copy
import os
import math
import csv
import io
import shutil
import tempfile
import threading
import time
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from collections import Counter

import joblib
import pandas as pd
import numpy as np

from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
import pymupdf
from live_pipeline import LivePipeline
from explainability import get_cached_explainability
from model_performance import get_model_performance
from anomaly_detection import get_isolation_detector, get_historical_anomaly_records
from geolocation import (
    PROVIDER,
    PROVIDER_DOCS,
    CACHE_TTL_SECONDS,
    classify_ip,
    geolocate_ip,
    geolocation_cache_size,
)
from feature_engineering import MODEL_COLUMNS
from csv_upload_processing import (
    DiskBackedRawCidds,
    LABEL_COLUMNS,
    detect_csv_format,
)
from csv_analysis_store import CsvAnalysisStore


# ============================================================
# CONFIGURATION
# ============================================================

BASE = Path(__file__).resolve().parent

MODEL_PATH = Path(
    os.getenv("CYBERSHIELD_MODEL", BASE / "final_models.joblib")
)

bundle = None
load_error = None
live_pipeline = None
historical_detections = []
HISTORICAL_DETECTION_LIMIT = 20_000
report_history = []

THRESHOLD = 0.5
BATCH_SIZE = 10_000
SAMPLE_LIMIT = 20

CATEGORICAL_COLUMNS = ["Proto", "Flags"]
CSV_JOB_ROOT = Path(tempfile.gettempdir()) / "cybershield-csv-jobs"
CSV_JOB_ROOT.mkdir(parents=True, exist_ok=True)
CSV_ANALYSIS_DB = Path(
    os.getenv("CYBERSHIELD_CSV_DB", BASE / "csv_analysis.sqlite3")
)
csv_analysis_store = CsvAnalysisStore(CSV_ANALYSIS_DB)
csv_jobs = {}
csv_job_tasks = set()
csv_jobs_lock = threading.RLock()
csv_prediction_lock = threading.Lock()


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="CyberShield API",
    description="Machine Learning Network Intrusion Detection API",
    version="0.3.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# REQUEST MODEL
# ============================================================

class TrafficFlow(BaseModel):
    features: dict[str, Any]


class ReportConfig(BaseModel):
    report_type: str
    source: str = "All"
    analysis_id: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    attack_family: str = "All"
    anomaly_status: str = "All"


class ReportExportConfig(ReportConfig):
    format: str


# ============================================================
# MODEL LOADING
# ============================================================

def get_bundle():

    global bundle, load_error

    if bundle is None:

        if not MODEL_PATH.exists():
            raise HTTPException(
                status_code=503,
                detail=f"Model file not found: {MODEL_PATH.name}",
            )

        try:
            # Only load your own trusted model artifact.
            bundle = joblib.load(MODEL_PATH)
            load_error = None

        except Exception as exc:
            load_error = str(exc)

            raise HTTPException(
                status_code=503,
                detail=f"Could not load model: {load_error}",
            )

    return bundle


# ============================================================
# FEATURE VALIDATION
# ============================================================

def prepare_features(features, columns):

    missing = [
        column
        for column in columns
        if column not in features
    ]

    if missing:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Missing model features",
                "missing": missing,
            },
        )

    cleaned = {}

    for column in columns:

        value = features[column]

        # Missing values are allowed because the trained
        # preprocessing pipelines contain imputers.
        if pd.isna(value) or (
            isinstance(value, str) and not value.strip()
        ):
            cleaned[column] = np.nan
            continue

        if column in CATEGORICAL_COLUMNS:

            if not isinstance(value, str):
                value = str(value)

            cleaned[column] = value.strip()

        else:

            try:
                number = float(value)

            except (TypeError, ValueError):

                raise HTTPException(
                    status_code=422,
                    detail={
                        "message": "Invalid numerical feature",
                        "feature": column,
                        "received": str(value),
                    },
                )

            if math.isinf(number):
                raise HTTPException(
                    status_code=422,
                    detail={
                        "message": "Infinite values are not allowed",
                        "feature": column,
                    },
                )

            cleaned[column] = number

    return pd.DataFrame(
        [cleaned],
        columns=columns,
    )


# ============================================================
# SHARED PREDICTION LOGIC
# ============================================================


def predict_dataframe(df, b):

    binary_model = b["binary"]
    multiclass_model = b.get("multiclass")
    family_labels = b.get("families", [])

    binary_classes = list(binary_model.classes_)

    if 1 not in binary_classes:
        raise ValueError(
            "Binary model does not contain attack class 1."
        )

    attack_index = binary_classes.index(1)

    binary_probabilities = binary_model.predict_proba(df)
    attack_probabilities = binary_probabilities[:, attack_index]

    is_attack = attack_probabilities >= THRESHOLD

    classifications = np.where(
        is_attack,
        "Attack",
        "Normal",
    )

    # Preserve the multiclass model's original prediction.
    multiclass_predictions = [None] * len(df)
    multiclass_confidences = [None] * len(df)

    # Only classify flows marked as attacks by the binary model.
    if multiclass_model is not None and is_attack.any():

        attack_rows = df.loc[is_attack]

        probabilities = multiclass_model.predict_proba(attack_rows)

        predicted_indices = probabilities.argmax(axis=1)
        predicted_classes = multiclass_model.classes_[predicted_indices]

        for position, class_id, confidence in zip(
            np.where(is_attack)[0],
            predicted_classes,
            probabilities.max(axis=1),
        ):

            class_id = int(class_id)

            if class_id < 0 or class_id >= len(family_labels):
                raise ValueError(
                    "Multiclass prediction does not match saved family labels."
                )

            multiclass_predictions[position] = str(
                family_labels[class_id]
            )

            multiclass_confidences[position] = float(confidence)

    results = []

    for i in range(len(df)):

        attack_probability = float(attack_probabilities[i])

        confidence = (
            attack_probability
            if is_attack[i]
            else 1.0 - attack_probability
        )

        multiclass_prediction = multiclass_predictions[i]
        multiclass_confidence = multiclass_confidences[i]

        # A normal multiclass prediction is not an attack family.
        if (
            is_attack[i]
            and multiclass_prediction is not None
            and multiclass_prediction != "normal"
        ):
            attack_family = multiclass_prediction
        else:
            attack_family = None

        model_disagreement = (
            bool(is_attack[i])
            and multiclass_prediction == "normal"
        )

        results.append({
            "classification": str(classifications[i]),
            "attack_probability": round(attack_probability, 6),
            "confidence": round(float(confidence), 6),

            "attack_family": attack_family,
            "family_confidence": (
                round(multiclass_confidence, 6)
                if attack_family is not None
                else None
            ),

            "multiclass_prediction": multiclass_prediction,
            "multiclass_confidence": (
                round(multiclass_confidence, 6)
                if multiclass_confidence is not None
                else None
            ),

            "model_disagreement": model_disagreement,
        })

    return results


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health():

    return {
        "api": "online",
        "model_file_present": MODEL_PATH.exists(),
        "models_loaded": bundle is not None,
        "load_error": load_error,
    }


# ============================================================
# MODEL INFORMATION
# ============================================================

@app.get("/api/model-performance")
def model_performance():
    try:
        return get_model_performance()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=f"Model performance data unavailable: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Model performance evaluation failed: {exc}")


@app.get("/api/settings")
def settings():
    b = get_bundle()
    live_status = live_capture_status()

    binary_model = b.get("binary")
    multiclass_model = b.get("multiclass")

    return {
        "application": {
            "name": "CyberShield SOC",
            "frontend_version": "0.1.0",
            "backend_name": app.title,
            "backend_version": app.version,
        },
        "api": {
            "url": "http://127.0.0.1:8000",
            "backend_available": True,
            "model_file_present": MODEL_PATH.exists(),
            "models_loaded": bundle is not None,
            "load_error": load_error,
        },
        "live_monitoring": {
            "running": bool(live_status.get("running") or live_status.get("capture", {}).get("running")),
            "interface": live_status.get("capture", {}).get("interface"),
            "capture_error": live_status.get("error") or live_status.get("capture", {}).get("error"),
        },
        "detection": {
            "binary_available": binary_model is not None,
            "binary_model": type(binary_model).__name__ if binary_model is not None else None,
            "binary_algorithm": type(binary_model.steps[-1][1]).__name__ if binary_model is not None and hasattr(binary_model, "steps") else None,
            "multiclass_available": multiclass_model is not None,
            "multiclass_model": type(multiclass_model).__name__ if multiclass_model is not None else None,
            "multiclass_algorithm": type(multiclass_model.steps[-1][1]).__name__ if multiclass_model is not None and hasattr(multiclass_model, "steps") else None,
            "feature_count": len(b.get("columns", [])),
            "selection": b.get("selection"),
            "threshold": THRESHOLD,
            "threshold_mutable": False,
        },
        "geolocation": {
            "provider": PROVIDER,
            "provider_docs": PROVIDER_DOCS,
            "cache_duration_seconds": CACHE_TTL_SECONDS,
            "accuracy_notice": "IP locations are registration/network estimates, not exact attacker or device locations.",
        },
    }


@app.get("/api/model-info")
def model_info():

    b = get_bundle()

    return {
        "binary_available": "binary" in b,
        "multiclass_available": "multiclass" in b,
        "families": b.get("families", []),
        "columns": b.get("columns", []),
        "feature_count": len(b.get("columns", [])),
        "selection": b.get("selection"),
        "threshold": THRESHOLD,
    }


@app.get("/api/explainability")
def explainability():

    b = get_bundle()

    try:
        return get_cached_explainability(
            b,
            MODEL_PATH,
            BASE / "data",
        )

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Explainability calculation failed: {exc}",
        )


# ============================================================
# MANUAL SINGLE-FLOW PREDICTION
# ============================================================

@app.post("/api/predict")
def predict(flow: TrafficFlow):

    b = get_bundle()

    if "binary" not in b:
        raise HTTPException(
            status_code=503,
            detail="Binary classifier is missing from the model.",
        )

    columns = b["columns"]

    row = prepare_features(
        flow.features,
        columns,
    )

    try:
        result = predict_dataframe(row, b)[0]

        result["threshold"] = THRESHOLD
        result["model"] = "CyberShield CIDDS-001"

        return result

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Prediction failed: {exc}",
        )


# ============================================================
# CSV UPLOAD AND BATCH PREDICTION
# ============================================================

CSV_METADATA_ALIASES = {
    "timestamp": ["Date first seen", "Timestamp", "timestamp", "Date", "Time"],
    "source_ip": ["Src IP Addr", "Source IP", "Src IP", "source_ip", "src_ip"],
    "destination_ip": [
        "Dst IP Addr",
        "Destination IP",
        "Dst IP",
        "Dest IP",
        "destination_ip",
        "dst_ip",
    ],
    "source_port": ["Src Pt", "Source Port", "Src Port", "source_port", "src_port"],
    "destination_port": [
        "Dst Pt",
        "Destination Port",
        "Dst Port",
        "Dest Port",
        "destination_port",
        "dst_port",
    ],
    "protocol": ["Proto", "Protocol", "protocol"],
}


def _csv_job_progress(job_id, values):
    with csv_jobs_lock:
        job = csv_jobs.get(job_id)
        if job is not None:
            job.update(copy.deepcopy(values))
    csv_analysis_store.update_progress(job_id, values)


def _prepare_csv_model_features(frame, columns, invalid_reasons):
    features = frame[columns].copy()
    invalid_rows = np.zeros(len(features), dtype=bool)

    for column in columns:
        values = features[column]
        if column in CATEGORICAL_COLUMNS:
            missing = (
                values.isna()
                | values.map(
                    lambda value: isinstance(value, str) and not value.strip()
                )
            )
            missing_count = int(missing.sum())
            if missing_count:
                invalid_reasons[column] = (
                    invalid_reasons.get(column, 0) + missing_count
                )
            invalid_rows |= missing.to_numpy()
            features[column] = values.map(
                lambda value: (
                    np.nan
                    if pd.isna(value) or (
                        isinstance(value, str) and not value.strip()
                    )
                    else str(value).strip()
                )
            )
        else:
            numeric = pd.to_numeric(values, errors="coerce")
            if np.isinf(numeric.dropna()).any():
                raise HTTPException(
                    status_code=422,
                    detail=f"Infinite values found in column: {column}",
                )
            missing = numeric.isna()
            missing_count = int(missing.sum())
            if missing_count:
                invalid_reasons[column] = (
                    invalid_reasons.get(column, 0) + missing_count
                )
            invalid_rows |= missing.to_numpy()
            features[column] = numeric

    return features[columns], int(invalid_rows.sum())


def _csv_label_distribution(counter):
    return dict(sorted(counter.items()))


def _run_csv_analysis(
    csv_path,
    filename,
    model_bundle,
    progress=None,
    detection_sink=None,
):
    started_at = time.perf_counter()
    columns = model_bundle["columns"]

    def publish(**values):
        if progress is not None:
            progress(values)

    try:
        header = pd.read_csv(csv_path, nrows=0)
    except pd.errors.EmptyDataError as exc:
        raise HTTPException(
            status_code=400,
            detail="The uploaded CSV file is empty.",
        ) from exc
    except pd.errors.ParserError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not parse CSV: {exc}",
        ) from exc

    input_format = detect_csv_format(header.columns, columns)
    if input_format is None:
        raise HTTPException(
            status_code=422,
            detail={
                "message": (
                    "CSV columns match neither the model's pre-engineered "
                    "schema nor the raw CIDDS-001 schema."
                ),
                "required_feature_count": len(columns),
            },
        )
    if input_format == "raw_cidds" and columns != MODEL_COLUMNS:
        raise HTTPException(
            status_code=503,
            detail="Raw CIDDS feature engineering does not match the loaded model schema.",
        )

    display_format = (
        "Raw CIDDS-001" if input_format == "raw_cidds" else "Pre-engineered"
    )
    available_metadata = {
        field: next(
            (name for name in aliases if name in header.columns),
            None,
        )
        for field, aliases in CSV_METADATA_ALIASES.items()
    }

    original_row_count = 0
    feature_ready_records = 0
    engineered_records = 0
    rejected_records = 0
    invalid_records = 0
    invalid_feature_records = 0
    rejection_reasons = Counter()
    invalid_reasons = Counter()
    invalid_feature_reasons = Counter()
    class_distribution = Counter()
    attack_type_distribution = Counter()
    total_predictions = 0
    attack_count = 0
    normal_count = 0
    family_counts = Counter()
    anomaly_status_counts = Counter()
    anomaly_score_total = 0.0
    anomaly_score_count = 0
    sample_predictions = []
    detections = []
    engineering_total = None

    def progress_snapshot(phase):
        publish(
            status="running",
            phase=phase,
            detected_format=display_format,
            original_row_count=original_row_count,
            feature_engineering_progress={
                "processed": feature_ready_records,
                "total": engineering_total,
                "engineered_records": engineered_records,
                "feature_ready_records": feature_ready_records,
                "rejected_records": rejected_records,
                "invalid_records": invalid_records,
                "invalid_feature_records": invalid_feature_records,
                "rejection_reasons": dict(rejection_reasons),
                "invalid_reasons": dict(invalid_reasons),
                "invalid_feature_reasons": dict(invalid_feature_reasons),
            },
            prediction_progress={
                "processed": total_predictions,
                "total": engineering_total,
                "attack_count": attack_count,
                "normal_count": normal_count,
            },
        )

    def retain_label_distribution(labels):
        if "class" in labels.columns:
            class_distribution.update(
                {
                    "(missing)" if pd.isna(value) else str(value): int(count)
                    for value, count in labels["class"].value_counts(
                        dropna=False
                    ).items()
                }
            )
        if "attackType" in labels.columns:
            attack_type_distribution.update(
                {
                    "(missing)" if pd.isna(value) else str(value): int(count)
                    for value, count in labels["attackType"].value_counts(
                        dropna=False
                    ).items()
                }
            )

    def process_batch(features, metadata, labels, source_rows):
        nonlocal feature_ready_records
        nonlocal engineered_records
        nonlocal invalid_records
        nonlocal invalid_feature_records
        nonlocal total_predictions
        nonlocal attack_count
        nonlocal normal_count
        nonlocal anomaly_score_total
        nonlocal anomaly_score_count

        model_features, invalid_batch_rows = _prepare_csv_model_features(
            features,
            columns,
            (
                invalid_feature_reasons
                if input_format == "raw_cidds"
                else invalid_reasons
            ),
        )
        feature_ready_records += len(model_features)
        if input_format == "raw_cidds":
            engineered_records += len(model_features)
            invalid_feature_records += invalid_batch_rows
        else:
            invalid_records += invalid_batch_rows
        retain_label_distribution(labels)
        progress_snapshot(
            "feature_engineering"
            if input_format == "raw_cidds"
            else "feature_validation"
        )

        results = predict_dataframe(model_features, model_bundle)
        anomaly_records = get_isolation_detector().score_dataframe(model_features)
        batch_detections = []

        for position, result in enumerate(results):
            anomaly = anomaly_records[position]
            anomaly_status_counts[anomaly.get("anomaly_status")] += 1
            anomaly_score = anomaly.get("anomaly_score_normalized")
            if anomaly_score is not None:
                anomaly_score_total += float(anomaly_score)
                anomaly_score_count += 1
            total_predictions += 1
            if result["classification"] == "Attack":
                attack_count += 1
                family = result["attack_family"]
                if family is not None:
                    family_counts[family] += 1
            else:
                normal_count += 1

            source_row = int(source_rows[position])
            if len(sample_predictions) < SAMPLE_LIMIT:
                sample_predictions.append({
                    "row": source_row,
                    **result,
                })

            def metadata_value(field):
                raw_metadata_columns = {
                    "timestamp": "Date first seen",
                    "source_ip": "Src IP Addr",
                    "destination_ip": "Dst IP Addr",
                    "source_port": "Src Pt",
                    "destination_port": "Dst Pt",
                    "protocol": "Proto",
                }
                column = (
                    raw_metadata_columns[field]
                    if input_format == "raw_cidds"
                    else available_metadata[field]
                )
                if column is None or column not in metadata.columns:
                    return None
                return _live_json_value(metadata.iloc[position][column])

            detection = {
                "id": f"csv-{total_predictions}",
                "timestamp": metadata_value("timestamp"),
                "source": "Historical CSV",
                "source_ip": metadata_value("source_ip"),
                "destination_ip": metadata_value("destination_ip"),
                "source_port": metadata_value("source_port"),
                "destination_port": metadata_value("destination_port"),
                "protocol": metadata_value("protocol"),
                "classification": result["classification"],
                "attack_family": result["attack_family"],
                "confidence": result["confidence"],
                "attack_probability": result["attack_probability"],
                "family_confidence": result["family_confidence"],
                "filename": filename,
                "row": source_row,
                **anomaly,
            }
            if detection_sink is not None:
                batch_detections.append(detection)
            if len(detections) < HISTORICAL_DETECTION_LIMIT:
                detections.append(detection)

        if detection_sink is not None:
            detection_sink(batch_detections)

        progress_snapshot("prediction")

    if input_format == "raw_cidds":
        with tempfile.TemporaryDirectory(
            prefix="csv-stage-",
            dir=CSV_JOB_ROOT,
        ) as staging_directory:
            database_path = Path(staging_directory) / "raw-cidds.sqlite3"
            with DiskBackedRawCidds(
                csv_path,
                database_path,
                batch_size=BATCH_SIZE,
            ) as raw_data:
                def raw_stage_progress(values):
                    nonlocal original_row_count
                    nonlocal rejected_records
                    nonlocal invalid_records
                    nonlocal engineering_total
                    original_row_count = values["original_row_count"]
                    rejected_records = values["rejected_records"]
                    invalid_records = values["invalid_records"]
                    rejection_reasons.clear()
                    rejection_reasons.update(values["rejection_reasons"])
                    invalid_reasons.clear()
                    invalid_reasons.update(values["invalid_reasons"])
                    if "engineering_total" in values:
                        engineering_total = values["engineering_total"]
                    progress_snapshot(values["phase"])

                raw_data.stage(progress=raw_stage_progress)
                for batch in raw_data.iter_engineered_batches():
                    process_batch(
                        batch["features"],
                        batch["metadata"],
                        batch["labels"],
                        batch["source_rows"],
                    )
    else:
        read_columns = list(dict.fromkeys(
            columns
            + [
                name for name in available_metadata.values()
                if name is not None
            ]
            + [name for name in LABEL_COLUMNS if name in header.columns]
        ))
        try:
            reader = pd.read_csv(
                csv_path,
                chunksize=BATCH_SIZE,
                usecols=read_columns,
                low_memory=False,
            )
            for chunk in reader:
                original_row_count += len(chunk)
                labels = chunk[
                    [name for name in LABEL_COLUMNS if name in chunk.columns]
                ].copy()
                metadata_columns = [
                    name for name in available_metadata.values()
                    if name is not None and name in chunk.columns
                ]
                metadata = chunk[metadata_columns].copy()
                source_rows = np.arange(
                    original_row_count - len(chunk) + 1,
                    original_row_count + 1,
                    dtype=np.int64,
                )
                process_batch(
                    chunk,
                    metadata,
                    labels,
                    source_rows,
                )
        except pd.errors.EmptyDataError as exc:
            raise HTTPException(
                status_code=400,
                detail="The uploaded CSV file is empty.",
            ) from exc
        except pd.errors.ParserError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"Could not parse CSV: {exc}",
            ) from exc
        engineering_total = original_row_count

    if total_predictions == 0:
        raise HTTPException(
            status_code=422,
            detail="The uploaded CSV contains no valid data rows to predict.",
        )

    warnings = []
    if rejected_records:
        warnings.append(
            f"{rejected_records:,} raw record(s) were rejected because their "
            "timestamp was invalid or missing."
        )
    if invalid_records:
        warnings.append(
            f"{invalid_records:,} record(s) contain missing or invalid values; "
            "the trained model imputers were used where applicable."
        )
    if invalid_feature_records:
        warnings.append(
            f"{invalid_feature_records:,} engineered record(s) contain one or "
            "more missing model feature values; the trained imputers handled them."
        )

    anomalous_count = anomaly_status_counts["Anomalous"]
    anomaly_summary = {
        "total_records": total_predictions,
        "anomalous_count": anomalous_count,
        "normal_count": anomaly_status_counts["Normal"],
        "unscored_count": max(
            0,
            total_predictions
            - anomaly_status_counts["Anomalous"]
            - anomaly_status_counts["Normal"],
        ),
        "anomaly_percentage": round(
            anomalous_count / total_predictions * 100,
            2,
        ),
        "average_score": (
            round(anomaly_score_total / anomaly_score_count, 6)
            if anomaly_score_count
            else None
        ),
    }

    result = {
        "status": "success",
        "filename": filename,
        "format": display_format,
        "total_rows": total_predictions,
        "original_row_count": original_row_count,
        "engineered_records": engineered_records,
        "feature_ready_records": feature_ready_records,
        "rejected_records": rejected_records,
        "invalid_records": invalid_records,
        "invalid_feature_records": invalid_feature_records,
        "rejection_reasons": dict(rejection_reasons),
        "invalid_reasons": dict(invalid_reasons),
        "invalid_feature_reasons": dict(invalid_feature_reasons),
        "warnings": warnings,
        "actual_class_distribution": _csv_label_distribution(class_distribution),
        "actual_attack_type_distribution": _csv_label_distribution(
            attack_type_distribution
        ),
        "processed_in_batches": True,
        "batch_size": BATCH_SIZE,
        "attack_count": attack_count,
        "normal_count": normal_count,
        "attack_percentage": round(attack_count / total_predictions * 100, 2),
        "normal_percentage": round(normal_count / total_predictions * 100, 2),
        "anomaly_summary": anomaly_summary,
        "attack_family_distribution": dict(family_counts),
        "sample_predictions": sample_predictions,
        "threshold": THRESHOLD,
        "model": "CyberShield CIDDS-001",
        "processing_seconds": round(time.perf_counter() - started_at, 3),
    }
    publish(
        status="running",
        phase="persisting",
        detected_format=display_format,
        original_row_count=original_row_count,
        feature_engineering_progress={
            "processed": feature_ready_records,
            "total": engineering_total,
            "engineered_records": engineered_records,
            "feature_ready_records": feature_ready_records,
            "rejected_records": rejected_records,
            "invalid_records": invalid_records,
            "invalid_feature_records": invalid_feature_records,
            "rejection_reasons": dict(rejection_reasons),
            "invalid_reasons": dict(invalid_reasons),
            "invalid_feature_reasons": dict(invalid_feature_reasons),
        },
        prediction_progress={
            "processed": total_predictions,
            "total": engineering_total,
            "attack_count": attack_count,
            "normal_count": normal_count,
        },
        result=result,
    )
    return result, detections


def _run_and_publish_csv(
    csv_path,
    filename,
    model_bundle,
    progress=None,
    analysis_id=None,
):
    global historical_detections
    with csv_prediction_lock:
        result, detections = _run_csv_analysis(
            csv_path,
            filename,
            model_bundle,
            progress,
            (
                lambda records: csv_analysis_store.insert_detections(
                    analysis_id,
                    records,
                )
                if analysis_id
                else None
            ),
        )
        historical_detections = detections
        if analysis_id:
            result["analysis_id"] = analysis_id
            csv_analysis_store.complete(analysis_id, result)
    return result


async def _save_csv_upload(file, destination):
    await file.seek(0)
    with open(destination, "wb") as output:
        while True:
            data = await file.read(1024 * 1024)
            if not data:
                break
            output.write(data)


def _csv_job_snapshot(job_id):
    with csv_jobs_lock:
        job = csv_jobs.get(job_id)
        return copy.deepcopy(job) if job is not None else None


async def _execute_csv_job(job_id, csv_path, filename, directory, model_bundle):
    _csv_job_progress(job_id, {
        "status": "running",
        "phase": "starting",
    })
    try:
        result = await asyncio.to_thread(
            _run_and_publish_csv,
            csv_path,
            filename,
            model_bundle,
            lambda values: _csv_job_progress(job_id, values),
            job_id,
        )
        result["analysis_id"] = job_id
        _csv_job_progress(job_id, {
            "status": "completed",
            "phase": "completed",
            "result": result,
        })
    except HTTPException as exc:
        _csv_job_progress(job_id, {
            "status": "failed",
            "phase": "failed",
            "error": exc.detail,
        })
        csv_analysis_store.fail(job_id, exc.detail)
    except Exception as exc:
        _csv_job_progress(job_id, {
            "status": "failed",
            "phase": "failed",
            "error": f"CSV prediction failed: {exc}",
        })
        csv_analysis_store.fail(job_id, f"CSV prediction failed: {exc}")
    finally:
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            with csv_jobs_lock:
                job = csv_jobs.get(job_id)
                if job is not None:
                    warning = f"Temporary CSV files could not be removed: {exc}"
                    job.setdefault("warnings", []).append(warning)
                    if job.get("result") is not None:
                        job["result"]["warnings"].append(warning)


@app.post("/api/predict/csv")
async def predict_csv(file: UploadFile = File(...)):
    model_bundle = get_bundle()
    if "binary" not in model_bundle:
        raise HTTPException(
            status_code=503,
            detail="Binary classifier is missing from the model.",
        )
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")

    directory = Path(tempfile.mkdtemp(prefix="csv-", dir=CSV_JOB_ROOT))
    csv_path = directory / "upload.csv"
    analysis_id = uuid.uuid4().hex
    try:
        await _save_csv_upload(file, csv_path)
        csv_analysis_store.create(analysis_id, file.filename)
        return await asyncio.to_thread(
            _run_and_publish_csv,
            csv_path,
            file.filename,
            model_bundle,
            None,
            analysis_id,
        )
    except HTTPException as exc:
        if csv_analysis_store.get(analysis_id) is not None:
            csv_analysis_store.fail(analysis_id, exc.detail)
        raise
    except Exception as exc:
        if csv_analysis_store.get(analysis_id) is not None:
            csv_analysis_store.fail(analysis_id, f"CSV prediction failed: {exc}")
        raise HTTPException(
            status_code=500,
            detail=f"CSV prediction failed: {exc}",
        ) from exc
    finally:
        await file.close()
        shutil.rmtree(directory)


@app.post("/api/predict/csv/jobs", status_code=202)
async def start_csv_prediction_job(file: UploadFile = File(...)):
    model_bundle = get_bundle()
    if "binary" not in model_bundle:
        raise HTTPException(
            status_code=503,
            detail="Binary classifier is missing from the model.",
        )
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")

    job_id = uuid.uuid4().hex
    directory = Path(tempfile.mkdtemp(
        prefix=f"{job_id}-",
        dir=CSV_JOB_ROOT,
    ))
    csv_path = directory / "upload.csv"
    try:
        await _save_csv_upload(file, csv_path)
    except Exception as upload_error:
        try:
            shutil.rmtree(directory)
        except OSError as cleanup_error:
            raise cleanup_error from upload_error
        raise
    finally:
        await file.close()

    try:
        csv_analysis_store.create(job_id, file.filename)
    except Exception as exc:
        try:
            shutil.rmtree(directory)
        except OSError as cleanup_error:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Could not create persistent CSV analysis session and "
                    f"temporary upload cleanup failed: {cleanup_error}"
                ),
            ) from exc
        raise HTTPException(
            status_code=500,
            detail=f"Could not create persistent CSV analysis session: {exc}",
        ) from exc
    job = {
        "job_id": job_id,
        "analysis_id": job_id,
        "status": "queued",
        "phase": "queued",
        "detected_format": None,
        "original_row_count": 0,
        "feature_engineering_progress": {
            "processed": 0,
            "total": None,
            "engineered_records": 0,
            "feature_ready_records": 0,
            "rejected_records": 0,
            "invalid_records": 0,
            "invalid_feature_records": 0,
            "rejection_reasons": {},
            "invalid_reasons": {},
            "invalid_feature_reasons": {},
        },
        "prediction_progress": {
            "processed": 0,
            "total": None,
            "attack_count": 0,
            "normal_count": 0,
        },
        "result": None,
        "error": None,
    }
    with csv_jobs_lock:
        csv_jobs[job_id] = job

    task = asyncio.create_task(
        _execute_csv_job(
            job_id,
            csv_path,
            file.filename,
            directory,
            model_bundle,
        )
    )
    csv_job_tasks.add(task)
    task.add_done_callback(csv_job_tasks.discard)
    return {
        "job_id": job_id,
        "analysis_id": job_id,
        "status": "queued",
    }


@app.get("/api/predict/csv/jobs/{job_id}")
def get_csv_prediction_job(job_id: str):
    job = _csv_job_snapshot(job_id)
    if job is None:
        job = csv_analysis_store.job_snapshot(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="CSV prediction job not found.")
    return job


@app.get("/api/csv/analyses")
def list_csv_analyses(
    page: int = 1,
    page_size: int | None = None,
    limit: int | None = None,
    search: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    status: str | None = None,
):
    page_size = page_size if page_size is not None else (limit or 100)
    if page < 1 or page_size < 1 or page_size > 500:
        raise HTTPException(
            status_code=400,
            detail="Page must be positive and page_size must be between 1 and 500.",
        )
    if status and status not in {
        "All", "queued", "running", "processing", "completed", "failed",
    }:
        raise HTTPException(status_code=400, detail="Invalid analysis status.")
    if start_date and end_date and start_date > end_date:
        raise HTTPException(
            status_code=400,
            detail="start_date must be on or before end_date.",
        )
    return csv_analysis_store.history(
        page=page,
        page_size=page_size,
        search=search,
        start_date=start_date.isoformat() if start_date else None,
        end_date=end_date.isoformat() if end_date else None,
        status=status,
    )


@app.get("/api/csv/analyses/{analysis_id}")
def get_csv_analysis(analysis_id: str):
    analysis = csv_analysis_store.get(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    return analysis


@app.delete("/api/csv/analyses/{analysis_id}")
def delete_csv_analysis(analysis_id: str):
    result = csv_analysis_store.delete(analysis_id)
    if result == "not_found":
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    if result == "processing":
        raise HTTPException(
            status_code=409,
            detail="An active CSV analysis cannot be deleted.",
        )
    return {"deleted": True, "analysis_id": analysis_id}


@app.get("/api/csv/analyses/{analysis_id}/detections")
def get_csv_analysis_detections(
    analysis_id: str,
    page: int = 1,
    page_size: int = 100,
    classification: str | None = None,
    attack_family: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    anomaly_status: str | None = None,
):
    session = csv_analysis_store.get(analysis_id)
    if session is None:
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    if page < 1 or page_size < 1 or page_size > 500:
        raise HTTPException(
            status_code=400,
            detail="Page must be positive and page_size must be between 1 and 500.",
        )
    unfiltered_completed_session = (
        session["status"] == "completed"
        and not classification
        and not attack_family
        and not protocol
        and not search
        and not start_time
        and not end_time
        and not anomaly_status
    )
    return csv_analysis_store.detections(
        analysis_id,
        page=page,
        page_size=page_size,
        total=(
            session["total_records"]
            if unfiltered_completed_session
            else None
        ),
        classification=classification,
        attack_family=attack_family,
        protocol=protocol,
        search=search,
        start_time=start_time,
        end_time=end_time,
        anomaly_status=anomaly_status,
    )


@app.get("/api/csv/analyses/{analysis_id}/anomaly-summary")
def get_csv_analysis_anomaly_summary(analysis_id: str):
    summary = csv_analysis_store.anomaly_summary(analysis_id)
    if summary is None:
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    return summary


@app.get("/api/csv/analyses/{analysis_id}/aggregates")
def get_csv_analysis_aggregates(
    analysis_id: str,
    classification: str | None = None,
    attack_family: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    anomaly_status: str | None = None,
):
    if csv_analysis_store.get(analysis_id) is None:
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    return csv_analysis_store.aggregates(
        analysis_id,
        classification=classification,
        attack_family=attack_family,
        protocol=protocol,
        search=search,
        start_time=start_time,
        end_time=end_time,
        anomaly_status=anomaly_status,
    )

# ============================================================
# LIVE CAPTURE API
# ============================================================

def _live_json_value(value):
    """Convert pandas/numpy values into JSON-safe values."""

    if pd.isna(value):
        return None

    if hasattr(value, "item"):
        value = value.item()

    if isinstance(value, pd.Timestamp):
        return value.isoformat()

    return value


@app.post("/api/live/start")
def start_live_capture(interface: int = 4):
    global live_pipeline

    if live_pipeline is not None:
        current_status = live_pipeline.status()

        if current_status["running"]:
            raise HTTPException(
                status_code=409,
                detail="Live capture is already running."
            )

    # Load the existing trained model.
    model_bundle = get_bundle()

    try:
        live_pipeline = LivePipeline(
            predictor=lambda df: predict_dataframe(
                df,
                model_bundle
            ),
            anomaly_scorer=lambda df: get_isolation_detector().score_dataframe(df),
            interface=interface
        )

        started = live_pipeline.start()

        if not started:
            raise HTTPException(
                status_code=409,
                detail="Could not start live capture."
            )

        return {
            "success": True,
            "message": "CyberShield live capture started.",
            "interface": interface,
            "model": "final_models.joblib"
        }

    except HTTPException:
        raise

    except Exception as exc:
        live_pipeline = None

        raise HTTPException(
            status_code=500,
            detail=f"Live capture startup failed: {str(exc)}"
        )


@app.post("/api/live/stop")
def stop_live_capture():
    global live_pipeline

    if live_pipeline is None:
        raise HTTPException(
            status_code=400,
            detail="Live capture has not been initialized."
        )

    live_pipeline.stop()

    return {
        "success": True,
        "message": "Live capture stopped.",
        "status": live_pipeline.status()
    }


@app.get("/api/live/status")
def live_capture_status():
    if live_pipeline is None:
        return {
            "initialized": False,
            "running": False,
            "message": "Live capture has not been started."
        }

    return {
        "initialized": True,
        **live_pipeline.status()
    }


@app.get("/api/live/predictions")
def get_live_predictions(limit: int = 100):
    if live_pipeline is None:
        raise HTTPException(
            status_code=400,
            detail="Start live capture first."
        )

    if limit < 1 or limit > 1000:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 1000."
        )

    batches = live_pipeline.get_predictions(
        max_batches=limit
    )

    output = []

    for batch in batches:
        predictions = batch["predictions"]
        flows = batch["flows"]
        anomalies = batch.get("anomalies")

        for index, prediction in enumerate(predictions):
            flow = flows.iloc[index]

            output.append({
                "timestamp": _live_json_value(
                    flow["Date first seen"]
                ),
                "source_ip": _live_json_value(
                    flow["Src IP Addr"]
                ),
                "destination_ip": _live_json_value(
                    flow["Dst IP Addr"]
                ),
                "source_port": _live_json_value(
                    flow["Src Pt"]
                ),
                "destination_port": _live_json_value(
                    flow["Dst Pt"]
                ),
                "protocol": _live_json_value(
                    flow["Proto"]
                ),
                "duration": _live_json_value(
                    flow["Duration"]
                ),
                "packets": _live_json_value(
                    flow["Packets"]
                ),
                "bytes": _live_json_value(
                    flow["Bytes"]
                ),
                "classification": prediction["classification"],
                "attack_probability": prediction["attack_probability"],
                "confidence": prediction["confidence"],
                "attack_family": prediction["attack_family"],
                "family_confidence": prediction["family_confidence"],
                "multiclass_prediction": prediction["multiclass_prediction"],
                "multiclass_confidence": prediction["multiclass_confidence"],
                "model_disagreement": prediction["model_disagreement"],
            **(anomalies[index] if anomalies is not None and index < len(anomalies) else {})
            })

    return {
        "count": len(output),
        "predictions": output
    }


@app.get("/api/detections")
def get_detections(
    limit: int = 20000,
    analysis_id: str | None = None,
    data_source: str | None = None,
    page: int = 1,
    page_size: int | None = None,
    classification: str = "All",
    attack_family: str = "All",
    protocol: str = "All",
    search: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
):
    if data_source is not None and data_source not in {
        "Live Monitoring",
        "CSV Analysis",
        "Combined",
    }:
        raise HTTPException(status_code=400, detail="Invalid data source.")
    if page_size is not None:
        if page < 1 or page_size < 1 or page_size > 500:
            raise HTTPException(
                status_code=400,
                detail="Page must be positive and page_size must be between 1 and 500.",
            )
        if classification not in {"All", "Attack", "Normal"}:
            raise HTTPException(status_code=400, detail="Invalid classification filter.")

        live_output = []
        if data_source != "CSV Analysis" and live_pipeline is not None:
            live_limit = 20_000
            for batch in live_pipeline.get_predictions(max_batches=live_limit):
                predictions = batch["predictions"]
                flows = batch["flows"]
                anomalies = batch.get("anomalies")
                for index, prediction in enumerate(predictions):
                    flow = flows.iloc[index]
                    live_output.append({
                        "id": f"live-{len(live_output)}-{_live_json_value(flow['Date first seen'])}",
                        "timestamp": _live_json_value(flow["Date first seen"]),
                        "source": "Live Capture",
                        "source_ip": _live_json_value(flow["Src IP Addr"]),
                        "destination_ip": _live_json_value(flow["Dst IP Addr"]),
                        "source_port": _live_json_value(flow["Src Pt"]),
                        "destination_port": _live_json_value(flow["Dst Pt"]),
                        "protocol": _live_json_value(flow["Proto"]),
                        "classification": prediction["classification"],
                        "attack_family": prediction["attack_family"],
                        "confidence": prediction["confidence"],
                        "attack_probability": prediction["attack_probability"],
                        "family_confidence": prediction["family_confidence"],
                        **(
                            anomalies[index]
                            if anomalies is not None and index < len(anomalies)
                            else {}
                        ),
                    })

        def matches(record):
            return (
                (classification == "All"
                 or record.get("classification") == classification)
                and (attack_family == "All"
                     or record.get("attack_family") == attack_family)
                and (protocol == "All" or record.get("protocol") == protocol)
                and (
                    not search
                    or search.lower() in " ".join(
                        str(record.get(field) or "")
                        for field in ("source_ip", "destination_ip", "protocol")
                    ).lower()
                )
                and (
                    not start_time
                    or str(record.get("timestamp") or "") >= start_time
                )
                and (
                    not end_time
                    or str(record.get("timestamp") or "") <= end_time
                )
            )

        live_output = [item for item in live_output if matches(item)]
        live_attack_count = sum(
            item.get("classification") == "Attack" for item in live_output
        )
        live_normal_count = sum(
            item.get("classification") == "Normal" for item in live_output
        )
        live_families = Counter(
            item["attack_family"]
            for item in live_output
            if item.get("classification") == "Attack" and item.get("attack_family")
        )
        live_hours = Counter()
        for item in live_output:
            timestamp = pd.to_datetime(item.get("timestamp"), utc=True, errors="coerce")
            if not pd.isna(timestamp):
                live_hours[timestamp.strftime("%Y-%m-%dT%H")] += 1

        csv_total = 0
        csv_output = []
        csv_aggregates = None
        if data_source != "Live Monitoring" and analysis_id:
            session = csv_analysis_store.get(analysis_id)
            if session is None:
                raise HTTPException(
                    status_code=404,
                    detail="CSV analysis session not found.",
                )
            has_csv_filters = (
                classification != "All"
                or attack_family != "All"
                or protocol != "All"
                or bool(search)
                or bool(start_time)
                or bool(end_time)
            )
            use_session_summary = (
                session["status"] == "completed" and not has_csv_filters
            )
            csv_page = csv_analysis_store.detections(
                analysis_id,
                page=page if data_source == "CSV Analysis" else 1,
                page_size=(
                    page_size
                    if data_source == "CSV Analysis"
                    else page * page_size
                ),
                classification=classification,
                attack_family=attack_family,
                protocol=protocol,
                search=search,
                start_time=start_time,
                end_time=end_time,
                total=(
                    session["total_records"]
                    if use_session_summary
                    else None
                ),
            )
            csv_total = csv_page["total"]
            csv_output = csv_page["detections"]
            if use_session_summary:
                csv_aggregates = {
                    "attack_count": session["attack_count"],
                    "normal_count": session["normal_count"],
                    "attack_family_distribution": session[
                        "attack_family_distribution"
                    ],
                }
            elif session["status"] == "completed" and not search and (
                classification in {"Attack", "Normal"}
            ):
                csv_aggregates = {
                    "attack_count": (
                        csv_total if classification == "Attack" else 0
                    ),
                    "normal_count": (
                        csv_total if classification == "Normal" else 0
                    ),
                    "attack_family_distribution": (
                        {attack_family: csv_total}
                        if classification == "Attack"
                        and attack_family != "All"
                        else {}
                    ),
                }
            else:
                csv_aggregates = csv_analysis_store.aggregates(
                    analysis_id,
                    classification=classification,
                    attack_family=attack_family,
                    protocol=protocol,
                    search=search,
                    start_time=start_time,
                    end_time=end_time,
                )

        combined = live_output + csv_output
        combined.sort(
            key=lambda item: str(item.get("timestamp") or ""),
            reverse=True,
        )
        total = len(live_output) + csv_total
        family_distribution = Counter(live_families)
        if csv_aggregates is not None:
            family_distribution.update(
                csv_aggregates["attack_family_distribution"]
            )
        offset = (page - 1) * page_size
        if data_source == "CSV Analysis":
            combined = csv_output
            offset = 0
        return {
            "count": total,
            "live_count": len(live_output),
            "historical_count": csv_total,
            "live_attack_count": live_attack_count,
            "live_normal_count": live_normal_count,
            "attack_count": live_attack_count + (
                csv_aggregates["attack_count"] if csv_aggregates else 0
            ),
            "normal_count": live_normal_count + (
                csv_aggregates["normal_count"] if csv_aggregates else 0
            ),
            "attack_family_distribution": dict(family_distribution),
            "live_attack_family_distribution": dict(live_families),
            "live_hourly_activity": [
                {"hour": hour, "count": count}
                for hour, count in sorted(live_hours.items())
            ],
            "page": page,
            "page_size": page_size,
            "detections": combined[offset:offset + page_size],
        }

    if limit < 1 or limit > 20000:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 20000.",
        )

    live_output = []
    if live_pipeline is not None:
        batches = live_pipeline.get_predictions(max_batches=limit)

        for batch in batches:
            predictions = batch["predictions"]
            flows = batch["flows"]
            anomalies = batch.get("anomalies")

            for index, prediction in enumerate(predictions):
                flow = flows.iloc[index]
                live_output.append({
                    "id": f"live-{len(live_output)}-{_live_json_value(flow['Date first seen'])}",
                    "timestamp": _live_json_value(flow["Date first seen"]),
                    "source": "Live Capture",
                    "source_ip": _live_json_value(flow["Src IP Addr"]),
                    "destination_ip": _live_json_value(flow["Dst IP Addr"]),
                    "source_port": _live_json_value(flow["Src Pt"]),
                    "destination_port": _live_json_value(flow["Dst Pt"]),
                    "protocol": _live_json_value(flow["Proto"]),
                    "classification": prediction["classification"],
                    "attack_family": prediction["attack_family"],
                    "confidence": prediction["confidence"],
                    "attack_probability": prediction["attack_probability"],
                    "family_confidence": prediction["family_confidence"],
                    **(anomalies[index] if anomalies is not None and index < len(anomalies) else {})
                })

    historical_output = list(historical_detections)
    combined = live_output + historical_output

    combined.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)

    return {
        "count": len(combined),
        "live_count": len(live_output),
        "historical_count": len(historical_output),
        "detections": combined[:limit],
    }


@app.get("/api/anomalies")
def get_anomalies(limit: int = 20000):
    if limit < 1 or limit > 20000:
        raise HTTPException(status_code=400, detail="Limit must be between 1 and 20000.")

    live_output = []
    if live_pipeline is not None:
        batches = live_pipeline.get_predictions(max_batches=limit)

        for batch in batches:
            predictions = batch["predictions"]
            flows = batch["flows"]
            anomalies = batch.get("anomalies")

            for index, prediction in enumerate(predictions):
                flow = flows.iloc[index]
                anomaly = anomalies[index] if anomalies is not None and index < len(anomalies) else {}
                live_output.append({
                    "id": f"anomaly-live-{len(live_output)}-{_live_json_value(flow['Date first seen'])}",
                    "timestamp": _live_json_value(flow["Date first seen"]),
                    "source": "Live Capture",
                    "source_ip": _live_json_value(flow["Src IP Addr"]),
                    "destination_ip": _live_json_value(flow["Dst IP Addr"]),
                    "source_port": _live_json_value(flow["Src Pt"]),
                    "destination_port": _live_json_value(flow["Dst Pt"]),
                    "protocol": _live_json_value(flow["Proto"]),
                    "classification": prediction["classification"],
                    "attack_family": prediction["attack_family"],
                    "confidence": prediction["confidence"],
                    **anomaly,
                })

    historical_output = [
        dict(item)
        for item in historical_detections
        if "anomaly_status" in item
    ]
    if not historical_output:
        historical_output = get_historical_anomaly_records(limit)

    combined = live_output + historical_output
    combined.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)

    return {
        "algorithm": "IsolationForest",
        "training_data": "Normal rows from backend/data/cidds_internal_sample.csv",
        "training_rows": 14115,
        "contamination": 0.05,
        "score_type": "negative Isolation Forest decision function; higher means more anomalous",
        "severity_method": "Training score percentiles: Elevated >= P50, Medium >= P90, High >= P95",
        "count": len(combined),
        "live_count": len(live_output),
        "historical_count": len(historical_output),
        "anomalous_count": sum(item.get("anomaly_status") == "Anomalous" for item in combined),
        "normal_count": sum(item.get("anomaly_status") == "Normal" for item in combined),
        "anomalies": combined[:limit],
    }


REPORT_TYPES = {
    "Security Overview Report",
    "Attack Detection Report",
    "Attack Family Analysis Report",
    "Anomaly Detection Report",
    "Network Monitoring Report",
    "Model Performance Report",
    "AI Explainability Report",
}


def _parse_report_time(value):
    if not value:
        return None
    parsed = pd.to_datetime(value, utc=True, errors="coerce")
    return None if pd.isna(parsed) else parsed


def _filter_report_records(records, config):
    source = {
        "CSV Analysis": "Historical CSV",
        "Live Monitoring": "Live Capture",
    }.get(config.source, config.source)
    attack_family = config.attack_family
    anomaly_status = config.anomaly_status
    start = _parse_report_time(config.start_time)
    end = _parse_report_time(config.end_time)

    filtered = []
    for item in records:
        if source not in {"All", "Combined"} and item.get("source") != source:
            continue
        if attack_family != "All" and item.get("attack_family") != attack_family:
            continue
        if anomaly_status != "All" and item.get("anomaly_status") != anomaly_status:
            continue

        timestamp = item.get("timestamp")
        if start or end:
            if not timestamp:
                continue
            parsed = pd.to_datetime(timestamp, utc=True, errors="coerce")
            if pd.isna(parsed):
                continue
            if start and parsed < start:
                continue
            if end and parsed > end:
                continue

        filtered.append(item)

    return filtered


def _count_values(records, field):
    counts = Counter()
    for item in records:
        value = item.get(field)
        if value:
            counts[str(value)] += 1
    return dict(counts)


def _all_live_detection_records():
    page_size = 500
    first = get_detections(
        page=1,
        page_size=page_size,
        data_source="Live Monitoring",
    )
    records = list(first["detections"])
    page_count = math.ceil(first["count"] / page_size)
    for page in range(2, page_count + 1):
        records.extend(get_detections(
            page=page,
            page_size=page_size,
            data_source="Live Monitoring",
        )["detections"])
    return records


def _collect_report_data(config):
    if config.report_type not in REPORT_TYPES:
        raise HTTPException(status_code=400, detail="Unsupported report type.")

    payload = {
        "report_type": config.report_type,
        "source": config.source,
        "start_time": config.start_time,
        "end_time": config.end_time,
        "attack_family": config.attack_family,
        "anomaly_status": config.anomaly_status,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "records": [],
        "statistics": {},
    }

    session_report_types = {
        "Security Overview Report",
        "Attack Detection Report",
        "Attack Family Analysis Report",
        "Anomaly Detection Report",
        "Network Monitoring Report",
    }
    if (
        config.analysis_id
        and config.source in {"CSV Analysis", "Combined"}
        and config.report_type in session_report_types
    ):
        session = csv_analysis_store.get(config.analysis_id)
        if session is None:
            raise HTTPException(
                status_code=404,
                detail="CSV analysis session not found.",
            )
        filters = {
            "attack_family": config.attack_family,
            "start_time": config.start_time,
            "end_time": config.end_time,
        }
        if config.report_type == "Attack Detection Report":
            filters["classification"] = "Attack"
        elif config.report_type == "Attack Family Analysis Report":
            filters["classification"] = "Attack"
        elif config.report_type == "Anomaly Detection Report":
            filters["anomaly_status"] = (
                None
                if config.anomaly_status == "All"
                else config.anomaly_status
            )
        aggregates = csv_analysis_store.aggregates(
            config.analysis_id,
            **filters,
        )
        csv_records = csv_analysis_store.detections(
            config.analysis_id,
            page=1,
            page_size=100,
            **filters,
        )["detections"]
        records = list(csv_records)
        total_records = aggregates["total_records"]
        attacks = aggregates["attack_count"]
        normals = aggregates["normal_count"]
        families = aggregates["attack_family_distribution"]
        if config.source == "Combined":
            live_records = _all_live_detection_records()
            live_records = _filter_report_records(
                live_records,
                config.model_copy(update={"source": "Live Monitoring"}),
            )
            if config.report_type == "Attack Detection Report":
                live_records = [
                    item for item in live_records
                    if item.get("classification") == "Attack"
                ]
            elif config.report_type == "Attack Family Analysis Report":
                live_records = [
                    item for item in live_records
                    if item.get("classification") == "Attack"
                    and item.get("attack_family")
                ]
            records.extend(live_records)
            total_records += len(live_records)
            attacks += sum(
                item.get("classification") == "Attack" for item in live_records
            )
            normals += sum(
                item.get("classification") == "Normal" for item in live_records
            )
            for family, count in _count_values(
                [
                    item for item in live_records
                    if item.get("classification") == "Attack"
                ],
                "attack_family",
            ).items():
                families[family] = families.get(family, 0) + count
        if config.report_type == "Attack Detection Report":
            records = [
                item for item in records
                if item.get("classification") == "Attack"
            ]
        elif config.report_type == "Attack Family Analysis Report":
            records = [
                item for item in records
                if item.get("classification") == "Attack"
                and item.get("attack_family")
            ]
        elif config.report_type == "Anomaly Detection Report":
            records = [
                item for item in records
                if config.anomaly_status == "All"
                or item.get("anomaly_status") == config.anomaly_status
            ]
        payload["source"] = config.source
        payload["analysis_id"] = config.analysis_id
        payload["analysis_filename"] = session["filename"]
        payload["records"] = records[:500]
        payload["statistics"] = {
            "total_records": total_records,
            "attacks": attacks,
            "normal": normals,
            "attack_percentage": round(
                attacks / total_records * 100,
                2,
            ) if total_records else 0.0,
            "attack_families": families,
            "anomalous": aggregates["anomalous_count"],
        }
        if config.report_type == "Network Monitoring Report":
            payload["live_status"] = live_capture_status()
        return payload

    if config.report_type in {
        "Security Overview Report",
        "Attack Detection Report",
        "Attack Family Analysis Report",
        "Network Monitoring Report",
    }:
        detection_payload = get_detections(limit=20000)
        records = _filter_report_records(detection_payload["detections"], config)

        if config.report_type == "Attack Detection Report":
            records = [item for item in records if item.get("classification") == "Attack"]
        if config.report_type == "Attack Family Analysis Report":
            records = [item for item in records if item.get("classification") == "Attack" and item.get("attack_family")]

        attacks = [item for item in records if item.get("classification") == "Attack"]
        normals = [item for item in records if item.get("classification") == "Normal"]
        payload["records"] = records
        payload["statistics"] = {
            "total_records": len(records),
            "attacks": len(attacks),
            "normal": len(normals),
            "attack_percentage": round(len(attacks) / len(records) * 100, 2) if records else 0.0,
            "attack_families": _count_values(attacks, "attack_family"),
        }

        if config.report_type == "Network Monitoring Report":
            status = live_capture_status()
            payload["live_status"] = status

    elif config.report_type == "Anomaly Detection Report":
        anomaly_payload = get_anomalies(limit=20000)
        records = _filter_report_records(anomaly_payload["anomalies"], config)
        anomalous = [item for item in records if item.get("anomaly_status") == "Anomalous"]
        normal = [item for item in records if item.get("anomaly_status") == "Normal"]
        payload["records"] = records
        payload["statistics"] = {
            "total_records": len(records),
            "anomalous": len(anomalous),
            "normal": len(normal),
            "anomaly_percentage": round(len(anomalous) / len(records) * 100, 2) if records else 0.0,
            "algorithm": anomaly_payload["algorithm"],
            "contamination": anomaly_payload["contamination"],
            "training_rows": anomaly_payload["training_rows"],
        }

    elif config.report_type == "Model Performance Report":
        payload["model_performance"] = get_model_performance()

    elif config.report_type == "AI Explainability Report":
        payload["explainability"] = get_cached_explainability(get_bundle(), MODEL_PATH, BASE / "data")

    return payload


@app.post("/api/reports/preview")
def preview_report(config: ReportConfig):
    return _collect_report_data(config)


REPORT_HISTORY_LIMIT = 100


def _csv_bytes(payload):
    report_type = payload["report_type"]
    output = io.StringIO(newline="")

    if report_type == "Model Performance Report":
        performance = payload["model_performance"]
        rows = [{"metric_group": "binary", "metric": key, "value": value} for key, value in performance["binary"].items() if isinstance(value, (int, float))]
        for family in performance["multiclass"]["per_class"]:
            rows.append({"metric_group": "multiclass_per_class", "metric": family["class_name"], "value": family["f1_score"]})
            rows.append({"metric_group": "multiclass_per_class_precision", "metric": family["class_name"], "value": family["precision"]})
            rows.append({"metric_group": "multiclass_per_class_recall", "metric": family["class_name"], "value": family["recall"]})
        fieldnames = ["metric_group", "metric", "value"]
    elif report_type == "AI Explainability Report":
        explanation = payload["explainability"]
        rows = explanation["features"]
        fieldnames = ["rank", "feature", "importance_mean", "importance_std"]
    elif report_type == "Network Monitoring Report":
        status = payload.get("live_status") or {}
        rows = [{"running": status.get("running", False), "initialized": status.get("initialized", False), "status_error": status.get("error"), **status.get("capture", {}), **status.get("pipeline", {})}]
        fieldnames = sorted({key for row in rows for key in row.keys()})
    else:
        rows = payload["records"]
        fieldnames = sorted({key for row in rows for key in row.keys()}) if rows else ["timestamp", "source", "source_ip", "destination_ip", "classification", "attack_family", "confidence"]

    if not rows:
        raise HTTPException(status_code=422, detail="This report has no underlying records to export.")

    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue().encode("utf-8-sig")


def _pdf_bytes(payload):
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    margin = 42
    y = 52

    def ensure_space(height=22):
        nonlocal y, page
        if y + height > 790:
            page = doc.new_page(width=595, height=842)
            y = 52

    def heading(text, size=16):
        nonlocal y
        ensure_space(size + 12)
        page.insert_text((margin, y), text, fontsize=size, color=(0.08, 0.18, 0.29))
        y += size + 12

    def paragraph(text, size=9):
        nonlocal y
        for line in str(text).splitlines() or [""]:
            ensure_space(15)
            page.insert_text((margin, y), line[:105], fontsize=size, color=(0.12, 0.16, 0.20))
            y += 13

    heading("CyberShield SOC")
    heading(payload["report_type"], 14)
    paragraph(f"Generated: {payload['generated_at']}")
    paragraph(f"Data source: {payload['source']} · Attack family: {payload['attack_family']} · Anomaly status: {payload['anomaly_status']}")
    if payload["start_time"] or payload["end_time"]:
        paragraph(f"Date/time range: {payload['start_time'] or 'Any'} to {payload['end_time'] or 'Any'}")

    heading("Executive Summary", 12)
    stats = payload.get("statistics", {})
    if stats:
        paragraph(f"Total records: {stats.get('total_records', 0)}")
        if "attacks" in stats:
            paragraph(f"Attacks: {stats.get('attacks', 0)} · Normal: {stats.get('normal', 0)} · Attack percentage: {stats.get('attack_percentage', 0)}%")
        if "anomalous" in stats:
            paragraph(f"Anomalous: {stats.get('anomalous', 0)} · Normal: {stats.get('normal', 0)} · Anomaly percentage: {stats.get('anomaly_percentage', 0)}%")
    elif payload["report_type"] == "Model Performance Report":
        performance = payload["model_performance"]
        paragraph(f"Binary accuracy: {performance['binary']['accuracy']:.4f}")
        paragraph(f"Binary F1: {performance['binary']['f1_score']:.4f}")
        paragraph(f"Multiclass accuracy: {performance['multiclass']['accuracy']:.4f}")
        paragraph(f"Multiclass macro F1: {performance['multiclass']['macro_f1']:.4f}")
    elif payload["report_type"] == "AI Explainability Report":
        explanation = payload["explainability"]
        paragraph(f"Experiment: {explanation.get('experiment', 'Unavailable')}")
        paragraph(f"Feature count: {len(explanation.get('features', []))}")

    heading("Relevant Statistics", 12)

    chart_items = []
    if stats.get("attack_families"):
        chart_items = sorted(stats["attack_families"].items(), key=lambda item: item[1], reverse=True)[:8]
    elif stats.get("anomalous") is not None:
        chart_items = [("Normal", stats.get("normal", 0)), ("Anomalous", stats.get("anomalous", 0))]
    elif payload["report_type"] == "Model Performance Report":
        chart_items = [(item["class_name"], round(item["f1_score"] * 100, 2)) for item in payload["model_performance"]["multiclass"]["per_class"]]

    if chart_items:
        heading("Chart", 11)
        ensure_space(110)
        chart_x = margin
        chart_y = y
        chart_width = 510
        chart_height = 88
        page.draw_line(pymupdf.Point(chart_x, chart_y + chart_height), pymupdf.Point(chart_x + chart_width, chart_y + chart_height), color=(0.35, 0.42, 0.48), width=1)
        max_value = max([float(value) for _, value in chart_items] or [1])
        slot = chart_width / max(len(chart_items), 1)
        for index, (label, value) in enumerate(chart_items):
            bar_height = chart_height * float(value) / max(max_value, 1)
            x = chart_x + index * slot + slot * 0.22
            page.draw_rect(pymupdf.Rect(x, chart_y + chart_height - bar_height, x + slot * 0.56, chart_y + chart_height), color=(0.10, 0.55, 0.85), fill=(0.10, 0.55, 0.85))
            page.insert_text((x, chart_y + chart_height + 12), str(label)[:12], fontsize=7, color=(0.12, 0.16, 0.20))
        y = chart_y + chart_height + 25

    if stats.get("attack_families"):
        for family, count in sorted(stats["attack_families"].items(), key=lambda item: item[1], reverse=True)[:12]:
            paragraph(f"Attack family {family}: {count}")

    heading("Detection Records", 12)
    records = payload.get("records", [])
    if records:
        for index, item in enumerate(records[:50], 1):
            ensure_space(55)
            lines = [
                f"{index}. {item.get('timestamp') or 'No timestamp'} | {item.get('source') or 'Unknown source'}",
                f"Source IP: {item.get('source_ip') or '—'} | Destination IP: {item.get('destination_ip') or '—'}",
                f"Classification: {item.get('classification') or '—'} | Family: {item.get('attack_family') or '—'} | Confidence: {item.get('confidence') if item.get('confidence') is not None else '—'}",
            ]
            if item.get("anomaly_status"):
                lines.append(f"Anomaly: {item.get('anomaly_status')} | Severity: {item.get('anomaly_severity') or '—'} | Score: {item.get('anomaly_score_normalized') if item.get('anomaly_score_normalized') is not None else '—'}")
            for line in lines:
                page.insert_text((margin, y), line[:105], fontsize=8, color=(0.12, 0.16, 0.20))
                y += 11
            y += 4
    else:
        paragraph("No underlying records matched the selected configuration.")

    page_count = doc.page_count
    for page_index in range(page_count):
        page = doc[page_index]
        page.insert_text((595 - 72, 812), f"Page {page_index + 1} of {page_count}", fontsize=8, color=(0.35, 0.40, 0.45))

    return doc.tobytes()


@app.post("/api/reports/export")
def export_report(config: ReportExportConfig):
    payload = _collect_report_data(config)
    safe_name = config.report_type.lower().replace(" ", "-")
    generated = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")

    if config.format.lower() == "csv":
        filename = f"cybershield-{safe_name}-{generated}.csv"
        report_history.insert(0, {
            "name": filename,
            "report_type": config.report_type,
            "generation_date": payload["generated_at"],
            "data_source": config.source,
            "export_format": "CSV",
        })
        del report_history[REPORT_HISTORY_LIMIT:]
        if (
            config.analysis_id
            and config.source in {"CSV Analysis", "Combined"}
            and config.report_type in {
                "Security Overview Report",
                "Attack Detection Report",
                "Attack Family Analysis Report",
                "Anomaly Detection Report",
                "Network Monitoring Report",
            }
        ):
            return StreamingResponse(
                _csv_analysis_report_chunks(config),
                media_type="text/csv",
                headers={"Content-Disposition": f"attachment; filename={filename}"},
            )
        content = _csv_bytes(payload)
        return StreamingResponse(io.BytesIO(content), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={filename}"})

    if config.format.lower() == "pdf":
        if not payload.get("records") and config.report_type not in {"Model Performance Report", "AI Explainability Report", "Network Monitoring Report"}:
            raise HTTPException(status_code=422, detail="This report has no underlying records to export.")
        content = _pdf_bytes(payload)
        filename = f"cybershield-{safe_name}-{generated}.pdf"
        report_history.insert(0, {
            "name": filename,
            "report_type": config.report_type,
            "generation_date": payload["generated_at"],
            "data_source": config.source,
            "export_format": "PDF",
        })
        del report_history[REPORT_HISTORY_LIMIT:]
        return StreamingResponse(io.BytesIO(content), media_type="application/pdf", headers={"Content-Disposition": f"attachment; filename={filename}"})

    raise HTTPException(status_code=400, detail="Supported export formats are CSV and PDF.")


def _csv_analysis_report_chunks(config):
    filters = {
        "attack_family": config.attack_family,
        "start_time": config.start_time,
        "end_time": config.end_time,
    }
    if config.report_type in {
        "Attack Detection Report",
        "Attack Family Analysis Report",
    }:
        filters["classification"] = "Attack"
    if config.report_type == "Anomaly Detection Report":
        filters["anomaly_status"] = (
            None if config.anomaly_status == "All" else config.anomaly_status
        )

    sample = csv_analysis_store.detections(
        config.analysis_id,
        page=1,
        page_size=1,
        **filters,
    )["detections"]
    fieldnames = sorted(sample[0]) if sample else [
        "timestamp",
        "source",
        "source_ip",
        "destination_ip",
        "classification",
        "attack_family",
        "confidence",
    ]
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    yield output.getvalue()
    output.seek(0)
    output.truncate(0)

    page = 1
    while True:
        batch = csv_analysis_store.detections(
            config.analysis_id,
            page=page,
            page_size=500,
            **filters,
        )["detections"]
        if not batch:
            break
        if config.report_type == "Attack Family Analysis Report":
            batch = [item for item in batch if item.get("attack_family")]
        if config.report_type == "Anomaly Detection Report":
            batch = [
                item for item in batch
                if config.anomaly_status == "All"
                or item.get("anomaly_status") == config.anomaly_status
            ]
        writer.writerows(batch)
        yield output.getvalue()
        output.seek(0)
        output.truncate(0)
        page += 1

    if config.source == "Combined":
        live_records = _filter_report_records(
            _all_live_detection_records(),
            config,
        )
        if config.report_type == "Attack Detection Report":
            live_records = [
                item for item in live_records
                if item.get("classification") == "Attack"
            ]
        elif config.report_type == "Attack Family Analysis Report":
            live_records = [
                item for item in live_records
                if item.get("classification") == "Attack"
                and item.get("attack_family")
            ]
        elif config.report_type == "Anomaly Detection Report":
            live_records = [
                item for item in live_records
                if config.anomaly_status == "All"
                or item.get("anomaly_status") == config.anomaly_status
            ]
        for start in range(0, len(live_records), 500):
            writer.writerows(live_records[start:start + 500])
            yield output.getvalue()
            output.seek(0)
            output.truncate(0)


@app.get("/api/reports/history")
def report_history_endpoint():
    return {"count": len(report_history), "reports": report_history}


def _csv_threat_map(analysis_id, classification, attack_family, start_time, end_time):
    session = csv_analysis_store.get(analysis_id)
    if session is None:
        raise HTTPException(status_code=404, detail="CSV analysis session not found.")
    if session["status"] != "completed":
        return {
            "provider": PROVIDER,
            "provider_docs": PROVIDER_DOCS,
            "accuracy_notice": "Coordinates are IP registration/network estimates.",
            "filtered_record_count": session["total_records"],
            "eligible_public_ip_count": 0,
            "excluded_ip_count": 0,
            "invalid_ip_count": 0,
            "failed_geolocation_count": 0,
            "marker_count": 0,
            "connection_count": 0,
            "markers": [],
            "connections": [],
        }

    candidates = csv_analysis_store.map_candidates(
        analysis_id,
        classification=classification,
        attack_family=attack_family,
        start_time=start_time,
        end_time=end_time,
    )
    markers_by_location = {}
    geolocation_status = {}
    eligible_public_ips = set()
    excluded = set()
    invalid = set()
    failed = 0
    for candidate in candidates["candidates"]:
        address = candidate["ip"]
        ip_classification = classify_ip(address)
        if not ip_classification["eligible"]:
            (invalid if ip_classification["reason"] == "invalid" else excluded).add(address)
            continue
        eligible_public_ips.add(address)
        location = geolocate_ip(address)
        geolocation_status[address] = location
        if location["status"] != "geolocated":
            if location["status"] in {"unknown", "unavailable"}:
                failed += 1
            continue
        key = (round(location["latitude"], 5), round(location["longitude"], 5))
        marker = markers_by_location.setdefault(key, {
            "latitude": location["latitude"],
            "longitude": location["longitude"],
            "city": location.get("city"),
            "region": location.get("region"),
            "country": location.get("country"),
            "country_code": location.get("country_code"),
            "source_ip_count": 0,
            "destination_ip_count": 0,
            "ip_addresses": set(),
            "count": 0,
            "attack_count": 0,
            "normal_count": 0,
            "attack_families": Counter(),
            "records": [],
        })
        marker["source_ip_count"] += candidate["source_ip_count"]
        marker["destination_ip_count"] += candidate["destination_ip_count"]
        marker["ip_addresses"].add(address)
        marker["count"] += candidate["count"]
        marker["attack_count"] += candidate["attack_count"]
        marker["normal_count"] += candidate["normal_count"]
        marker["attack_families"].update(candidate["attack_families"])
        for record in csv_analysis_store.ip_detections(
            analysis_id,
            address,
            classification=classification,
            attack_family=attack_family,
            start_time=start_time,
            end_time=end_time,
            limit=10,
        ):
            if len(marker["records"]) < 10 and not any(
                item["id"] == record["id"] for item in marker["records"]
            ):
                marker["records"].append(record)

    markers = []
    for marker in markers_by_location.values():
        marker["ip_addresses"] = sorted(marker["ip_addresses"])
        markers.append(marker)

    connections = []
    seen_connections = set()
    for marker in markers:
        for item in marker["records"]:
            source_location = geolocation_status.get(item.get("source_ip"))
            destination_location = geolocation_status.get(item.get("destination_ip"))
            if (
                not source_location
                or not destination_location
                or source_location.get("status") != "geolocated"
                or destination_location.get("status") != "geolocated"
            ):
                continue
            key = item.get("id")
            if key in seen_connections:
                continue
            seen_connections.add(key)
            connections.append({
                "source_ip": item.get("source_ip"),
                "destination_ip": item.get("destination_ip"),
                "source_latitude": source_location["latitude"],
                "source_longitude": source_location["longitude"],
                "destination_latitude": destination_location["latitude"],
                "destination_longitude": destination_location["longitude"],
                "classification": item.get("classification"),
                "attack_family": item.get("attack_family"),
                "timestamp": item.get("timestamp"),
            })

    return {
        "provider": PROVIDER,
        "provider_docs": PROVIDER_DOCS,
        "accuracy_notice": "Coordinates represent IP registration/network-estimated location, not the exact attacker or device location.",
        "cache_entries": geolocation_cache_size(),
        "filtered_record_count": candidates["filtered_record_count"],
        "candidate_ip_count": len(candidates["candidates"]),
        "eligible_public_ip_count": len(eligible_public_ips),
        "excluded_ip_count": len(excluded),
        "invalid_ip_count": len(invalid),
        "failed_geolocation_count": failed,
        "marker_count": len(markers),
        "connection_count": len(connections),
        "markers": markers,
        "connections": connections[:2000],
    }


@app.get("/api/threat-map")
def threat_map(
    source: str = "All",
    classification: str = "All",
    attack_family: str = "All",
    start_time: str | None = None,
    end_time: str | None = None,
    analysis_id: str | None = None,
    data_source: str | None = None,
):
    if source not in {"All", "Live Capture", "Historical CSV"}:
        raise HTTPException(status_code=400, detail="Invalid source filter.")
    if classification not in {"All", "Attack", "Normal"}:
        raise HTTPException(status_code=400, detail="Invalid classification filter.")
    if data_source is not None and data_source not in {
        "Live Monitoring",
        "CSV Analysis",
        "Combined",
    }:
        raise HTTPException(status_code=400, detail="Invalid data source.")

    if data_source == "CSV Analysis" and source == "Live Capture":
        return {
            "provider": PROVIDER,
            "provider_docs": PROVIDER_DOCS,
            "accuracy_notice": "Coordinates are IP registration/network estimates.",
            "filtered_record_count": 0,
            "eligible_public_ip_count": 0,
            "excluded_ip_count": 0,
            "invalid_ip_count": 0,
            "failed_geolocation_count": 0,
            "marker_count": 0,
            "connection_count": 0,
            "markers": [],
            "connections": [],
        }
    if data_source == "Combined" and source == "Live Capture":
        data_source = "Live Monitoring"
        analysis_id = None
    if data_source == "CSV Analysis" and not analysis_id:
        return {
            "provider": PROVIDER,
            "provider_docs": PROVIDER_DOCS,
            "accuracy_notice": "Coordinates are IP registration/network estimates.",
            "filtered_record_count": 0,
            "eligible_public_ip_count": 0,
            "excluded_ip_count": 0,
            "invalid_ip_count": 0,
            "failed_geolocation_count": 0,
            "marker_count": 0,
            "connection_count": 0,
            "markers": [],
            "connections": [],
        }
    if data_source == "Combined" and not analysis_id:
        data_source = "Live Monitoring"
    if data_source == "Live Monitoring" and source == "Historical CSV":
        return {
            "provider": PROVIDER,
            "provider_docs": PROVIDER_DOCS,
            "accuracy_notice": "Coordinates are IP registration/network estimates.",
            "filtered_record_count": 0,
            "eligible_public_ip_count": 0,
            "excluded_ip_count": 0,
            "invalid_ip_count": 0,
            "failed_geolocation_count": 0,
            "marker_count": 0,
            "connection_count": 0,
            "markers": [],
            "connections": [],
        }
    if data_source in {"CSV Analysis", "Combined"} and analysis_id:
        csv_map = _csv_threat_map(
            analysis_id,
            classification,
            attack_family,
            start_time,
            end_time,
        )
        if data_source == "CSV Analysis" or source == "Historical CSV":
            return csv_map
        live_map = threat_map(
            source="Live Capture",
            classification=classification,
            attack_family=attack_family,
            start_time=start_time,
            end_time=end_time,
            data_source="Live Monitoring",
        )
        merged = {}
        for marker in live_map.get("markers", []) + csv_map.get("markers", []):
            key = (round(marker["latitude"], 5), round(marker["longitude"], 5))
            target = merged.setdefault(key, {
                **marker,
                "ip_addresses": [],
                "records": [],
                "attack_families": {},
                "count": 0,
                "attack_count": 0,
                "normal_count": 0,
                "source_ip_count": 0,
                "destination_ip_count": 0,
            })
            target["ip_addresses"] = sorted(
                set(target["ip_addresses"]) | set(marker.get("ip_addresses", []))
            )
            target["records"] = (target["records"] + marker.get("records", []))[:10]
            for family, count in marker.get("attack_families", {}).items():
                target["attack_families"][family] = (
                    target["attack_families"].get(family, 0) + count
                )
            for field in (
                "count",
                "attack_count",
                "normal_count",
                "source_ip_count",
                "destination_ip_count",
            ):
                target[field] += marker.get(field, 0)
        return {
            **live_map,
            "filtered_record_count": (
                live_map.get("filtered_record_count", 0)
                + csv_map.get("filtered_record_count", 0)
            ),
            "eligible_public_ip_count": (
                live_map.get("eligible_public_ip_count", 0)
                + csv_map.get("eligible_public_ip_count", 0)
            ),
            "excluded_ip_count": (
                live_map.get("excluded_ip_count", 0)
                + csv_map.get("excluded_ip_count", 0)
            ),
            "invalid_ip_count": (
                live_map.get("invalid_ip_count", 0)
                + csv_map.get("invalid_ip_count", 0)
            ),
            "failed_geolocation_count": (
                live_map.get("failed_geolocation_count", 0)
                + csv_map.get("failed_geolocation_count", 0)
            ),
            "markers": list(merged.values()),
            "marker_count": len(merged),
            "connections": (
                live_map.get("connections", []) + csv_map.get("connections", [])
            )[:2000],
            "connection_count": (
                live_map.get("connection_count", 0)
                + csv_map.get("connection_count", 0)
            ),
        }

    detection_payload = (
        get_detections(limit=20000)
        if data_source is None
        else {"detections": _all_live_detection_records()}
    )
    start = _parse_report_time(start_time)
    end = _parse_report_time(end_time)

    records = []
    excluded_ip_count = 0
    invalid_ip_count = 0

    for item in detection_payload["detections"]:
        if source != "All" and item.get("source") != source:
            continue
        if classification != "All" and item.get("classification") != classification:
            continue
        if attack_family != "All" and item.get("attack_family") != attack_family:
            continue

        if start or end:
            timestamp = item.get("timestamp")
            if not timestamp:
                continue
            parsed = pd.to_datetime(timestamp, utc=True, errors="coerce")
            if pd.isna(parsed):
                continue
            if start and parsed < start:
                continue
            if end and parsed > end:
                continue

        records.append(item)

    aggregate_locations = {}
    geolocation_status = {}
    public_ips = set()
    excluded_ips = set()
    failed_geolocation_count = 0

    for item in records:
        for role, field in (("source", "source_ip"), ("destination", "destination_ip")):
            address = item.get(field)
            if not address:
                continue

            classification_status = classify_ip(address)
            if not classification_status["eligible"]:
                if classification_status["reason"] == "invalid":
                    invalid_ip_count += 1
                else:
                    excluded_ip_count += 1
                excluded_ips.add(str(address))
                continue

            public_ips.add(str(address))

    for address in sorted(public_ips)[:200]:
        geolocation = geolocate_ip(address)
        geolocation_status[address] = geolocation
        if geolocation["status"] != "geolocated":
            if geolocation["status"] in {"unknown", "unavailable"}:
                failed_geolocation_count += 1
            continue

        latitude = geolocation["latitude"]
        longitude = geolocation["longitude"]
        key = (round(latitude, 5), round(longitude, 5))

        location = aggregate_locations.setdefault(key, {
            "latitude": latitude,
            "longitude": longitude,
            "city": geolocation.get("city"),
            "region": geolocation.get("region"),
            "country": geolocation.get("country"),
            "country_code": geolocation.get("country_code"),
            "source_ips": set(),
            "destination_ips": set(),
            "ip_addresses": set(),
            "record_keys": set(),
            "count": 0,
            "attack_count": 0,
            "normal_count": 0,
            "attack_families": Counter(),
            "records": [],
        })

        for item in records:
            source_address = item.get("source_ip")
            destination_address = item.get("destination_ip")
            matched = source_address == address or destination_address == address
            if not matched:
                continue

            record_key = (
                item.get("timestamp"),
                item.get("source"),
                source_address,
                destination_address,
                item.get("classification"),
                item.get("attack_family"),
            )
            if record_key in location["record_keys"]:
                continue
            location["record_keys"].add(record_key)

            location["count"] += 1
            location["ip_addresses"].add(address)
            if source_address == address:
                location["source_ips"].add(address)
            if destination_address == address:
                location["destination_ips"].add(address)
            if item.get("classification") == "Attack":
                location["attack_count"] += 1
                if item.get("attack_family"):
                    location["attack_families"][item["attack_family"]] += 1
            else:
                location["normal_count"] += 1
            if len(location["records"]) < 10:
                location["records"].append({
                    "timestamp": item.get("timestamp"),
                    "source": item.get("source"),
                    "source_ip": source_address,
                    "destination_ip": destination_address,
                    "classification": item.get("classification"),
                    "attack_family": item.get("attack_family"),
                    "confidence": item.get("confidence"),
                })

    markers = []
    for location in aggregate_locations.values():
        markers.append({
            "latitude": location["latitude"],
            "longitude": location["longitude"],
            "city": location["city"],
            "region": location["region"],
            "country": location["country"],
            "country_code": location["country_code"],
            "source_ip_count": len(location["source_ips"]),
            "ip_addresses": sorted(location["ip_addresses"]),
            "destination_ip_count": len(location["destination_ips"]),
            "count": location["count"],
            "attack_count": location["attack_count"],
            "normal_count": location["normal_count"],
            "attack_families": dict(location["attack_families"]),
            "records": location["records"],
        })

    connections = []
    for item in records:
        source_address = item.get("source_ip")
        destination_address = item.get("destination_ip")
        source_location = geolocation_status.get(source_address)
        destination_location = geolocation_status.get(destination_address)

        if not source_location or not destination_location:
            continue
        if source_location.get("status") != "geolocated" or destination_location.get("status") != "geolocated":
            continue

        connections.append({
            "source_ip": source_address,
            "destination_ip": destination_address,
            "source_latitude": source_location["latitude"],
            "source_longitude": source_location["longitude"],
            "destination_latitude": destination_location["latitude"],
            "destination_longitude": destination_location["longitude"],
            "classification": item.get("classification"),
            "attack_family": item.get("attack_family"),
            "timestamp": item.get("timestamp"),
        })

    return {
        "provider": PROVIDER,
        "provider_docs": PROVIDER_DOCS,
        "accuracy_notice": "Coordinates represent IP registration/network-estimated location, not the exact attacker or device location.",
        "cache_entries": geolocation_cache_size(),
        "filtered_record_count": len(records),
        "eligible_public_ip_count": len(public_ips),
        "excluded_ip_count": excluded_ip_count,
        "invalid_ip_count": invalid_ip_count,
        "failed_geolocation_count": failed_geolocation_count,
        "marker_count": len(markers),
        "connection_count": len(connections),
        "markers": markers,
        "connections": connections[:2000],
    }
