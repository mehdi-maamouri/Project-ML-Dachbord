
from pathlib import Path
from collections import Counter

import joblib
import pandas as pd
import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

BASE = Path(__file__).resolve().parent

CSV_PATH = BASE / "data" / "cidds_internal_sample.csv"
MODEL_PATH = BASE / "final_models.joblib"

print("Loading dataset...")
df = pd.read_csv(CSV_PATH)

print("Loading trained models...")
bundle = joblib.load(MODEL_PATH)

columns = bundle["columns"]
binary_model = bundle["binary"]
multiclass_model = bundle["multiclass"]
families = bundle["families"]

X = df[columns].copy()

# Preserve missing values for the trained imputers.
for col in ["Proto", "Flags"]:
    X[col] = X[col].map(
        lambda v: np.nan if pd.isna(v) or not str(v).strip()
        else str(v).strip()
    )

for col in columns:
    if col not in ["Proto", "Flags"]:
        X[col] = pd.to_numeric(X[col], errors="coerce")

# --------------------------------------------------
# GROUND-TRUTH LABELS
# --------------------------------------------------

true_families = df["attackType"].astype(str).replace(
    {"---": "normal"}
)

true_binary = (true_families != "normal").astype(int)

# --------------------------------------------------
# BINARY PREDICTIONS
# --------------------------------------------------

binary_classes = list(binary_model.classes_)
attack_index = binary_classes.index(1)

probabilities = binary_model.predict_proba(X)
attack_probabilities = probabilities[:, attack_index]

pred_binary = (attack_probabilities >= 0.5).astype(int)

print("\n" + "=" * 65)
print("BINARY CLASSIFICATION RESULTS")
print("=" * 65)

print("Accuracy :", round(accuracy_score(true_binary, pred_binary), 4))
print("Precision:", round(precision_score(true_binary, pred_binary, zero_division=0), 4))
print("Recall   :", round(recall_score(true_binary, pred_binary, zero_division=0), 4))
print("F1-score :", round(f1_score(true_binary, pred_binary, zero_division=0), 4))

print("\nBinary confusion matrix")
print("Labels: [Normal, Attack]")
print(confusion_matrix(true_binary, pred_binary, labels=[0, 1]))

# --------------------------------------------------
# END-TO-END FAMILY PREDICTIONS
# --------------------------------------------------

pred_families = np.full(len(X), "normal", dtype=object)

attack_positions = np.where(pred_binary == 1)[0]

if len(attack_positions):
    attack_X = X.iloc[attack_positions]

    family_probs = multiclass_model.predict_proba(attack_X)
    family_indices = family_probs.argmax(axis=1)
    family_classes = multiclass_model.classes_[family_indices]

    for position, class_id in zip(attack_positions, family_classes):
        class_id = int(class_id)

        if class_id < 0 or class_id >= len(families):
            raise ValueError(f"Unexpected family class: {class_id}")

        pred_families[position] = families[class_id]

labels = ["normal", "dos", "portScan", "pingScan", "bruteForce"]

print("\n" + "=" * 65)
print("MULTICLASS END-TO-END RESULTS")
print("=" * 65)

print("\nClassification report:")
print(
    classification_report(
        true_families,
        pred_families,
        labels=labels,
        zero_division=0,
        digits=4,
    )
)

print("Family confusion matrix")
print("Label order:", labels)
print(
    confusion_matrix(
        true_families,
        pred_families,
        labels=labels,
    )
)

print("\n" + "=" * 65)
print("PREDICTION COUNTS")
print("=" * 65)

print("Actual labels:")
print(Counter(true_families))

print("\nPredicted labels:")
print(Counter(pred_families))

print("\nBinary attack predictions:", int(pred_binary.sum()))
print("Binary normal predictions:", int((pred_binary == 0).sum()))

print("\nEVALUATION COMPLETE.")
