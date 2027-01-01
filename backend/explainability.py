import base64
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from threading import Lock

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.inspection import permutation_importance
from sklearn.model_selection import train_test_split


RANDOM_STATE = 42
TEST_SIZE = 0.25
CAPS = {
    "normal": 30_000,
    "dos": 15_000,
    "portScan": 10_000,
    "pingScan": 10_000,
    "bruteForce": 10_000,
}
DROP_GROUPS = {"IP context", "Time"}
FEATURE_GROUPS = {
    "Time": ["Hour", "DayOfWeek", "IsWeekend", "IsNight", "Hour_sin", "Hour_cos", "DoW_sin", "DoW_cos"],
    "Rates": ["BytesPerPacket", "PacketsPerSecond", "BytesPerSecond", "IsZeroDuration"],
    "Ports": ["Src Pt_WellKnown", "Dst Pt_WellKnown", "Src_PortCategory", "Dst_PortCategory", "Dst_CommonService", "SamePort"],
    "TCP flags": ["Flag_URG", "Flag_ACK", "Flag_PSH", "Flag_RST", "Flag_SYN", "Flag_FIN", "FlagCount", "SynOnly"],
    "IP context": ["Src_IsPrivate", "Dst_IsPrivate", "SameSubnet24"],
    "Behaviour": ["Src_FlowCount", "Src_UniqueDstIP", "Src_UniqueDstPt", "Dst_FlowCount", "Dst_UniqueSrcIP", "Src_PortScanRatio"],
}
RAW_COLUMNS = ["Duration", "Proto", "Src Pt", "Dst Pt", "Packets", "Bytes", "Flows", "Flags", "Tos"]
ALL_COLUMNS = RAW_COLUMNS + [column for group in FEATURE_GROUPS.values() for column in group]
PARQUET_FILES = (
    "CIDDS-001-external-week1_FE.parquet",
    "CIDDS-001-internal-week1_FE.parquet",
)

_cache_lock = Lock()
_cache_key = None
_cache_value = None


def _families(classes, attacks):
    classes = classes.astype("string").str.lower()
    families = attacks.astype("string").where(classes != "normal", "normal")
    return families.mask(
        classes.isin(["suspicious", "unknown"]) | families.isin(["---", ""])
    )


def _sample_environment(path, environment):
    parquet = pq.ParquetFile(path)
    counts = pd.Series(dtype="float64")

    for batch in parquet.iter_batches(
        batch_size=200_000,
        columns=["class", "attackType"],
    ):
        frame = batch.to_pandas()
        counts = counts.add(
            _families(frame["class"], frame["attackType"]).value_counts(),
            fill_value=0,
        )

    fractions = {
        family: min(1.0, CAPS.get(family, 10_000) / count)
        for family, count in counts.items()
    }
    random = np.random.default_rng(RANDOM_STATE)
    selected_batches = []

    for batch in parquet.iter_batches(
        batch_size=100_000,
        columns=ALL_COLUMNS + ["class", "attackType"],
    ):
        frame = batch.to_pandas()
        frame["family"] = _families(frame["class"], frame["attackType"])
        probabilities = (
            frame["family"].map(fractions).astype("float64").fillna(0).to_numpy()
        )
        selected = frame.loc[random.random(len(frame)) < probabilities].copy()
        selected["weight"] = 1 / selected["family"].map(fractions).astype("float64")
        selected["Environment"] = environment
        selected_batches.append(selected)

    return pd.concat(selected_batches, ignore_index=True)


def _build_test_data(data_directory, columns):
    paths = [data_directory / name for name in PARQUET_FILES]
    missing_files = [str(path.name) for path in paths if not path.is_file()]
    if missing_files:
        raise FileNotFoundError(f"Required processed Parquet files are missing: {missing_files}")

    required = set(ALL_COLUMNS + ["class", "attackType"])
    for path in paths:
        available = set(pq.ParquetFile(path).schema.names)
        missing_columns = sorted(required - available)
        if missing_columns:
            raise ValueError(f"{path.name} is missing required columns: {missing_columns}")

    sampled = pd.concat(
        [
            _sample_environment(paths[0], "external"),
            _sample_environment(paths[1], "internal"),
        ],
        ignore_index=True,
    )

    excluded = [
        column
        for group_name, group_columns in FEATURE_GROUPS.items()
        if group_name in DROP_GROUPS
        for column in group_columns
    ]
    deduplicate_columns = [column for column in ALL_COLUMNS if column not in excluded]
    cleaned = sampled.drop_duplicates(
        subset=deduplicate_columns + ["family"]
    ).reset_index(drop=True)

    missing_model_columns = [column for column in columns if column not in cleaned]
    if missing_model_columns:
        raise ValueError(f"Processed data is missing model columns: {missing_model_columns}")

    features = cleaned[columns].copy()
    for column in ("Proto", "Flags"):
        if column in features:
            features[column] = features[column].astype("object").where(
                features[column].notna(), np.nan
            )

    labels = (cleaned["family"] != "normal").astype("int8")
    families = cleaned["family"].astype(str)
    train_indices, test_indices = train_test_split(
        np.arange(len(cleaned)),
        test_size=TEST_SIZE,
        stratify=families,
        random_state=RANDOM_STATE,
    )

    return {
        "x_test": features.iloc[test_indices],
        "y_test": labels.iloc[test_indices].to_numpy(),
        "source_records": sum(pq.ParquetFile(path).metadata.num_rows for path in paths),
        "sampled_records": len(sampled),
        "processed_records": len(cleaned),
        "train_records": len(train_indices),
        "test_records": len(test_indices),
        "duplicate_records_removed": len(sampled) - len(cleaned),
        "family_counts": {
            str(name): int(count)
            for name, count in cleaned["family"].value_counts().items()
        },
    }


def _calculate_explainability(bundle, model_path, data_directory):
    binary_pipeline = bundle.get("binary")
    if binary_pipeline is None:
        raise ValueError("The model bundle does not contain a binary classifier.")

    classifier = binary_pipeline.named_steps.get("clf")
    if classifier is None or classifier.__class__.__name__ != "LGBMClassifier":
        raise ValueError("The saved binary classifier is not the expected LightGBM model.")

    model_columns = bundle.get("columns", [])
    if not model_columns:
        raise ValueError("The model bundle does not contain its input feature columns.")

    data = _build_test_data(data_directory, model_columns)
    transform = binary_pipeline[:-1]
    transformed_test = np.asarray(transform.transform(data["x_test"]))
    feature_names = [str(name) for name in transform.get_feature_names_out()]

    if transformed_test.ndim != 2 or transformed_test.shape[1] != len(feature_names):
        raise ValueError("The saved preprocessing pipeline returned incompatible feature data.")
    if len(feature_names) == 0:
        raise ValueError("The saved preprocessing pipeline returned no features.")

    sample_indices = np.random.default_rng(RANDOM_STATE).choice(
        len(transformed_test),
        min(500, len(transformed_test)),
        replace=False,
    )
    processed_sample = transformed_test[sample_indices]
    label_sample = data["y_test"][sample_indices]

    permutation = permutation_importance(
        classifier,
        processed_sample,
        label_sample,
        scoring="f1_macro",
        n_repeats=3,
        random_state=RANDOM_STATE,
    )
    order = np.argsort(permutation.importances_mean)[::-1]
    feature_results = [
        {
            "feature": feature_names[index],
            "importance_mean": float(permutation.importances_mean[index]),
            "importance_std": float(permutation.importances_std[index]),
            "rank": rank,
        }
        for rank, index in enumerate(order, start=1)
    ]

    import matplotlib

    matplotlib.use("Agg", force=True)
    import matplotlib.pyplot as plt
    import shap

    shap_explanation = shap.TreeExplainer(classifier)(processed_sample)
    shap_values = np.asarray(shap_explanation.values)
    if shap_values.ndim == 3:
        shap_values = shap_values[:, :, 1]
    if shap_values.shape != processed_sample.shape:
        raise ValueError(
            f"SHAP returned shape {shap_values.shape}; expected {processed_sample.shape}."
        )

    image = BytesIO()
    try:
        shap.summary_plot(
            shap_values,
            processed_sample,
            feature_names=feature_names,
            max_display=min(15, len(feature_names)),
            show=False,
        )
        figure = plt.gcf()
        figure.set_size_inches(11, 6.5)
        figure.savefig(image, format="png", dpi=130, bbox_inches="tight", facecolor="white")
    finally:
        plt.close("all")

    model_file = Path(model_path)
    data_files = [data_directory / name for name in PARQUET_FILES]
    experiment_date = datetime.now(timezone.utc).date().isoformat()

    return {
        "experiment": "New Explainability Run – Recalculated on Available Dataset",
        "experiment_date": experiment_date,
        "dataset": {
            "name": "CIDDS-001 feature-engineered Parquet data (available project copy)",
            "files": [path.name for path in data_files],
            "source_records": data["source_records"],
            "sampled_records": data["sampled_records"],
            "processed_records": data["processed_records"],
            "duplicate_records_removed": data["duplicate_records_removed"],
            "train_records": data["train_records"],
            "test_records": data["test_records"],
            "permutation_and_shap_sample_records": len(sample_indices),
            "family_counts": data["family_counts"],
            "sampling": "Seed 42; per-environment family caps matching the notebook; deduplicate on retained feature groups; stratified 75/25 family split with seed 42.",
        },
        "model": {
            "binary_classifier": classifier.__class__.__name__,
            "multiclass_classifier": bundle.get("multiclass").named_steps["clf"].__class__.__name__
            if bundle.get("multiclass") is not None
            else None,
            "feature_selection": bundle.get("selection"),
            "input_feature_count": len(model_columns),
            "processed_feature_count": len(feature_names),
            "model_file": model_file.name,
        },
        "methods": {
            "permutation_importance": {
                "scoring": "f1_macro",
                "repeats": 3,
                "random_state": RANDOM_STATE,
                "sample_records": len(sample_indices),
                "values": "mean and standard deviation across permutation repeats",
            },
            "shap": {
                "explainer": "TreeExplainer",
                "sample_records": len(sample_indices),
                "random_state": RANDOM_STATE,
                "plot": "SHAP summary plot of the LightGBM binary classifier",
            },
        },
        "features": feature_results,
        "shap_summary_png": "data:image/png;base64," + base64.b64encode(image.getvalue()).decode("ascii"),
        "original_notebook_note": "This is a new explainability run on the available processed Parquets. The original notebook test artifacts are unavailable, so these values are not numerically identical reproductions of its results.",
    }


def get_cached_explainability(bundle, model_path, data_directory):
    global _cache_key, _cache_value

    model_path = Path(model_path)
    data_directory = Path(data_directory)
    artifact_paths = [model_path] + [data_directory / name for name in PARQUET_FILES]
    cache_key = tuple(
        (str(path.resolve()), path.stat().st_size, path.stat().st_mtime_ns)
        for path in artifact_paths
    )

    if _cache_key == cache_key and _cache_value is not None:
        return _cache_value

    with _cache_lock:
        if _cache_key == cache_key and _cache_value is not None:
            return _cache_value

        value = _calculate_explainability(bundle, model_path, data_directory)
        _cache_key = cache_key
        _cache_value = value
        return value