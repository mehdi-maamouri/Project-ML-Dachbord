import hashlib
import joblib
import pandas as pd
import numpy as np

from pathlib import Path
from functools import lru_cache
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_curve,
    roc_auc_score,
)

BASE = Path(__file__).resolve().parent
MODEL_PATH = BASE / "final_models.joblib"
CSV_PATH = BASE / "data" / "cidds_internal_sample.csv"
EVALUATION_LABEL = "New Evaluation Experiment"


def _file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def _safe_float(value):
    value = float(value)
    return None if not np.isfinite(value) else value


@lru_cache(maxsize=2)
def calculate_model_performance(model_digest, csv_digest):
    bundle = joblib.load(MODEL_PATH)
    frame = pd.read_csv(CSV_PATH)

    columns = bundle["columns"]
    binary_model = bundle["binary"]
    multiclass_model = bundle["multiclass"]
    families = bundle["families"]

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

    if "attackType" not in frame.columns:
        raise ValueError("The evaluation CSV does not contain the attackType ground-truth column.")

    true_families = frame["attackType"].astype(str).replace({"---": "normal"})
    true_binary = (true_families != "normal").astype(int)

    binary_classes = list(binary_model.classes_)
    attack_index = binary_classes.index(1)
    attack_probabilities = binary_model.predict_proba(features)[:, attack_index]
    predicted_binary = (attack_probabilities >= 0.5).astype(int)

    false_positive_rate, true_positive_rate, thresholds = roc_curve(
        true_binary,
        attack_probabilities,
    )

    binary_matrix = confusion_matrix(true_binary, predicted_binary, labels=[0, 1])

    pred_families = np.full(len(features), "normal", dtype=object)
    attack_positions = np.where(predicted_binary == 1)[0]

    if len(attack_positions):
        attack_features = features.iloc[attack_positions]
        family_probabilities = multiclass_model.predict_proba(attack_features)
        family_indices = family_probabilities.argmax(axis=1)
        family_classes = multiclass_model.classes_[family_indices]

        for position, class_id in zip(attack_positions, family_classes):
            class_id = int(class_id)
            if class_id < 0 or class_id >= len(families):
                raise ValueError("Unexpected family class returned by the multiclass model.")
            pred_families[position] = families[class_id]

    evaluation_class_order = ["normal", "dos", "portScan", "pingScan", "bruteForce"]
    family_report = classification_report(
        true_families,
        pred_families,
        labels=evaluation_class_order,
        zero_division=0,
        digits=4,
        output_dict=True,
    )

    family_matrix = confusion_matrix(
        true_families,
        pred_families,
        labels=evaluation_class_order,
    )

    per_class = []
    for class_name in evaluation_class_order:
        values = family_report[class_name]
        per_class.append({
            "class_name": class_name,
            "precision": _safe_float(values["precision"]),
            "recall": _safe_float(values["recall"]),
            "f1_score": _safe_float(values["f1-score"]),
            "support": int(values["support"]),
        })

    macro_values = family_report["macro avg"]
    weighted_values = family_report["weighted avg"]

    return {
        "experiment": EVALUATION_LABEL,
        "experiment_description": (
            "Recalculated on cidds_internal_sample.csv using the saved CyberShield model bundle. "
            "This is not the original notebook holdout artifact."
        ),
        "dataset": {
            "name": "cidds_internal_sample.csv",
            "path": "backend/data/cidds_internal_sample.csv",
            "records": int(len(frame)),
            "ground_truth_column": "attackType",
            "csv_sha256_prefix": csv_digest,
            "model_sha256_prefix": model_digest,
        },
        "methodology": {
            "binary_positive_class": 1,
            "binary_positive_label": "Attack",
            "binary_negative_label": "Normal",
            "binary_threshold": 0.5,
            "binary_averaging": "binary",
            "multiclass_end_to_end": True,
            "multiclass_class_order": evaluation_class_order,
            "bundle_family_order": families,
            "multiclass_macro_averaging": "macro",
            "multiclass_weighted_averaging": "weighted",
        },
        "models": {
            "binary": {
                "name": type(binary_model).__name__,
                "algorithm": type(binary_model.steps[-1][1]).__name__,
                "input_features": len(columns),
                "feature_selection": "PermutationSelector (15 transformed features)",
            },
            "multiclass": {
                "name": type(multiclass_model).__name__,
                "algorithm": type(multiclass_model.steps[-1][1]).__name__,
                "input_features": len(columns),
                "feature_selection": "PermutationSelector (15 transformed features)",
            },
            "artifact": "backend/final_models.joblib",
        },
        "binary": {
            "accuracy": _safe_float(accuracy_score(true_binary, predicted_binary)),
            "precision": _safe_float(precision_score(true_binary, predicted_binary, zero_division=0)),
            "recall": _safe_float(recall_score(true_binary, predicted_binary, zero_division=0)),
            "f1_score": _safe_float(f1_score(true_binary, predicted_binary, zero_division=0)),
            "roc_auc": _safe_float(roc_auc_score(true_binary, attack_probabilities)),
            "confusion_matrix": binary_matrix.tolist(),
            "confusion_matrix_labels": ["Normal", "Attack"],
            "roc_curve": {
                "false_positive_rate": [float(value) for value in false_positive_rate],
                "true_positive_rate": [float(value) for value in true_positive_rate],
                "thresholds": [
                    _safe_float(value)
                    for value in thresholds
                ],
            },
        },
        "multiclass": {
            "accuracy": _safe_float(accuracy_score(true_families, pred_families)),
            "macro_precision": _safe_float(macro_values["precision"]),
            "macro_recall": _safe_float(macro_values["recall"]),
            "macro_f1": _safe_float(macro_values["f1-score"]),
            "weighted_precision": _safe_float(weighted_values["precision"]),
            "weighted_recall": _safe_float(weighted_values["recall"]),
            "weighted_f1": _safe_float(weighted_values["f1-score"]),
            "confusion_matrix": family_matrix.tolist(),
            "confusion_matrix_labels": evaluation_class_order,
            "per_class": per_class,
            "classification_report": family_report,
        },
        "limitations": {
            "original_holdout_available": False,
            "original_metric_tables_available": False,
            "message": (
                "The original notebook is present, but saved X_test, y_test, split indices, "
                "classification reports, confusion matrices, ROC values, and exported metric tables were not found."
            ),
        },
    }


def get_model_performance():
    model_digest = _file_digest(MODEL_PATH)
    csv_digest = _file_digest(CSV_PATH)
    return calculate_model_performance(model_digest, csv_digest)
