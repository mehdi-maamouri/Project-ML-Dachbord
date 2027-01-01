import hashlib
from functools import lru_cache

import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler

BASE = Path(__file__).resolve().parent
MODEL_PATH = BASE / "final_models.joblib"
CSV_PATH = BASE / "data" / "cidds_internal_sample.csv"
CONTAMINATION = 0.05
RANDOM_STATE = 42


def _file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def _prepare_features(frame, columns):
    features = frame[columns].copy()

    for column in ["Proto", "Flags"]:
        if column in features.columns:
            features[column] = features[column].map(
                lambda value: np.nan
                if pd.isna(value) or (isinstance(value, str) and not value.strip())
                else str(value).strip()
            )

    for column in columns:
        if column not in ["Proto", "Flags"]:
            features[column] = pd.to_numeric(features[column], errors="coerce")

    features = features.replace([np.inf, -np.inf], np.nan)
    return features


class IsolationAnomalyDetector:
    def __init__(self, pipeline, training_scores, threshold, feature_columns):
        self.pipeline = pipeline
        self.training_scores = training_scores
        self.threshold = threshold
        self.feature_columns = feature_columns

        score_min = float(np.min(training_scores))
        score_max = float(np.max(training_scores))
        self.score_min = score_min
        self.score_max = score_max

    def score_dataframe(self, frame):
        features = _prepare_features(frame, self.feature_columns)
        raw_scores = -self.pipeline.decision_function(features)
        predictions = self.pipeline.predict(features)

        normalized = np.clip(
            (raw_scores - self.score_min) / max(self.score_max - self.score_min, 1e-12),
            0.0,
            1.0,
        )

        p50 = float(np.percentile(self.training_scores, 50))
        p90 = float(np.percentile(self.training_scores, 90))
        p95 = float(np.percentile(self.training_scores, 95))

        records = []
        for raw_score, norm_score, prediction in zip(raw_scores, normalized, predictions):
            if prediction == -1:
                status = "Anomalous"
            else:
                status = "Normal"

            if raw_score >= p95:
                severity = "High"
            elif raw_score >= p90:
                severity = "Medium"
            elif raw_score >= p50:
                severity = "Elevated"
            else:
                severity = "Low"

            records.append({
                "anomaly_status": status,
                "anomaly_score": float(raw_score),
                "anomaly_score_normalized": float(norm_score),
                "anomaly_severity": severity,
                "anomaly_threshold": float(self.threshold),
            })

        return records


@lru_cache(maxsize=2)
def calculate_isolation_detector(model_digest, csv_digest):
    bundle = joblib.load(MODEL_PATH)
    frame = pd.read_csv(CSV_PATH)

    if "attackType" not in frame.columns:
        raise ValueError("Training labels column attackType is unavailable.")

    columns = bundle["columns"]
    labels = frame["attackType"].astype(str).replace({"---": "normal"})
    normal_frame = frame.loc[labels == "normal", columns].copy()

    if normal_frame.empty:
        raise ValueError("No normal rows are available to train the anomaly baseline.")

    features = _prepare_features(normal_frame, columns)
    categorical = [column for column in ["Proto", "Flags"] if column in columns]
    numeric = [column for column in columns if column not in categorical]

    transformers = []
    if numeric:
        transformers.append((
            "numeric",
            Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", RobustScaler()),
            ]),
            numeric,
        ))

    if categorical:
        transformers.append((
            "categorical",
            Pipeline([
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
            ]),
            categorical,
        ))

    preprocessing = ColumnTransformer(transformers, remainder="drop")
    isolation_forest = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    pipeline = Pipeline([
        ("preprocessing", preprocessing),
        ("detector", isolation_forest),
    ])

    pipeline.fit(features)

    training_scores = -pipeline.decision_function(features)
    threshold = float(np.percentile(training_scores, 95))

    detector = IsolationAnomalyDetector(
        pipeline=pipeline,
        training_scores=training_scores,
        threshold=threshold,
        feature_columns=columns,
    )

    return detector


def get_isolation_detector():
    model_digest = _file_digest(MODEL_PATH)
    csv_digest = _file_digest(CSV_PATH)
    return calculate_isolation_detector(model_digest, csv_digest)


@lru_cache(maxsize=2)
def calculate_historical_anomaly_records(model_digest, csv_digest):
    bundle = joblib.load(MODEL_PATH)
    frame = pd.read_csv(CSV_PATH)
    columns = bundle["columns"]
    features = _prepare_features(frame, columns)

    binary_model = bundle["binary"]
    multiclass_model = bundle["multiclass"]
    families = bundle["families"]

    binary_classes = list(binary_model.classes_)
    attack_index = binary_classes.index(1)
    attack_probabilities = binary_model.predict_proba(features)[:, attack_index]
    predicted_binary = (attack_probabilities >= 0.5).astype(int)

    anomaly_results = get_isolation_detector().score_dataframe(features)
    family_predictions = [None] * len(frame)

    attack_positions = np.where(predicted_binary == 1)[0]
    if len(attack_positions):
        family_probabilities = multiclass_model.predict_proba(features.iloc[attack_positions])
        family_indices = family_probabilities.argmax(axis=1)
        family_classes = multiclass_model.classes_[family_indices]
        for position, class_id in zip(attack_positions, family_classes):
            class_id = int(class_id)
            if class_id < 0 or class_id >= len(families):
                continue
            if families[class_id] != "normal":
                family_predictions[position] = families[class_id]

    records = []
    for index, anomaly in enumerate(anomaly_results):
        is_attack = bool(predicted_binary[index])
        records.append({
            "id": f"anomaly-csv-{index + 1}",
            "timestamp": None,
            "source": "Historical CSV",
            "source_ip": None,
            "destination_ip": None,
            "source_port": _live_value(frame.iloc[index].get("Src Pt")) if "Src Pt" in frame.columns else None,
            "destination_port": _live_value(frame.iloc[index].get("Dst Pt")) if "Dst Pt" in frame.columns else None,
            "protocol": str(frame.iloc[index]["Proto"]) if "Proto" in frame.columns and pd.notna(frame.iloc[index]["Proto"]) else None,
            "classification": "Attack" if is_attack else "Normal",
            "attack_family": family_predictions[index],
            "confidence": float(attack_probabilities[index] if is_attack else 1 - attack_probabilities[index]),
            "filename": "cidds_internal_sample.csv",
            "row": index + 1,
            **anomaly,
        })

    return records


def _live_value(value):
    if pd.isna(value):
        return None
    return value.item() if hasattr(value, "item") else value


def get_historical_anomaly_records(limit=20000):
    model_digest = _file_digest(MODEL_PATH)
    csv_digest = _file_digest(CSV_PATH)
    return calculate_historical_anomaly_records(model_digest, csv_digest)[:limit]
