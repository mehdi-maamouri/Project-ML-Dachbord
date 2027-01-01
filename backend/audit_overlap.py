
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from pathlib import Path
from sklearn.model_selection import train_test_split

DATA = Path("data")

EVALUATION_FILE = DATA / "cidds_internal_sample.csv"

PARQUET_FILES = [
    DATA / "CIDDS-001-external-week1_FE.parquet",
    DATA / "CIDDS-001-internal-week1_FE.parquet",
]

MODEL_COLUMNS = [
    "Duration", "Proto", "Src Pt", "Dst Pt", "Packets",
    "Bytes", "Flows", "Flags", "Tos",
    "BytesPerPacket", "PacketsPerSecond", "BytesPerSecond",
    "IsZeroDuration", "Src Pt_WellKnown", "Dst Pt_WellKnown",
    "Src_PortCategory", "Dst_PortCategory", "Dst_CommonService",
    "SamePort", "Flag_URG", "Flag_ACK", "Flag_PSH",
    "Flag_RST", "Flag_SYN", "Flag_FIN", "FlagCount",
    "SynOnly", "Src_FlowCount", "Src_UniqueDstIP",
    "Src_UniqueDstPt", "Dst_FlowCount", "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

COMPARE_COLUMNS = MODEL_COLUMNS + ["attackType"]

CAPS = {
    "normal": 30000,
    "dos": 15000,
    "portScan": 10000,
    "pingScan": 10000,
    "bruteForce": 10000
}

def family_of(cls, attack):
    cls = cls.astype("string").str.lower()
    fam = attack.astype("string").where(cls != "normal", "normal")
    return fam.mask(
        cls.isin(["suspicious", "unknown"]) |
        fam.isin(["---", ""])
    )

def sample_file(path):
    pf = pq.ParquetFile(path)

    counts = pd.Series(dtype=float)

    # Reproduce notebook family counts.
    for batch in pf.iter_batches(
        batch_size=200_000,
        columns=["class", "attackType"]
    ):
        d = batch.to_pandas()
        counts = counts.add(
            family_of(d["class"], d["attackType"]).value_counts(),
            fill_value=0
        )

    fractions = {
        family: min(1.0, CAPS.get(family, 10000) / count)
        for family, count in counts.items()
    }

    rng = np.random.default_rng(42)
    selected_parts = []

    columns = COMPARE_COLUMNS + ["class"]

    # Reproduce notebook sampling in original batch order.
    for batch in pf.iter_batches(
        batch_size=100_000,
        columns=columns
    ):
        d = batch.to_pandas()

        d["family"] = family_of(d["class"], d["attackType"])

        probabilities = (
            d["family"].map(fractions)
            .astype("float64")
            .fillna(0)
            .to_numpy()
        )

        keep = rng.random(len(d)) < probabilities

        selected_parts.append(
            d.loc[keep, COMPARE_COLUMNS + ["family"]].copy()
        )

    result = pd.concat(selected_parts, ignore_index=True)

    print(f"{path.name}: reconstructed {len(result):,} sampled rows")

    return result

def make_hashes(df):
    d = df[COMPARE_COLUMNS].copy()

    for col in MODEL_COLUMNS:
        if col not in ["Proto", "Flags"]:
            d[col] = pd.to_numeric(
                d[col], errors="coerce"
            ).astype("float64")

    for col in ["Proto", "Flags", "attackType"]:
        d[col] = d[col].astype("string").fillna("<MISSING>")

    return pd.util.hash_pandas_object(
        d, index=False
    ).to_numpy()

print("=" * 70)
print("CYBERSHIELD TRAINING OVERLAP AUDIT")
print("=" * 70)

for path in PARQUET_FILES + [EVALUATION_FILE]:
    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")

# Notebook order: external first, then internal.
sampled = pd.concat(
    [sample_file(path) for path in PARQUET_FILES],
    ignore_index=True
)

print("\nReconstructed notebook sample:", len(sampled))

# Reconstruct the notebook's exact 75/25 stratified split.
train_idx, test_idx = train_test_split(
    np.arange(len(sampled)),
    test_size=0.25,
    stratify=sampled["family"],
    random_state=42
)

train_hashes = set(make_hashes(sampled.iloc[train_idx]))
test_hashes = set(make_hashes(sampled.iloc[test_idx]))

evaluation = pd.read_csv(EVALUATION_FILE)

missing = [
    col for col in COMPARE_COLUMNS
    if col not in evaluation.columns
]

if missing:
    raise ValueError(f"Evaluation CSV is missing columns: {missing}")

evaluation_hashes = make_hashes(evaluation)

train_matches = np.array([
    h in train_hashes for h in evaluation_hashes
])

test_matches = np.array([
    h in test_hashes for h in evaluation_hashes
])

print("\n" + "=" * 70)
print("RESULTS")
print("=" * 70)

print("Evaluation rows:", len(evaluation))
print("Reconstructed training rows:", len(train_idx))
print("Reconstructed held-out rows:", len(test_idx))

print(
    "Matching training signatures:",
    int(train_matches.sum())
)

print(
    "Matching held-out signatures:",
    int(test_matches.sum())
)

print(
    "Matching neither:",
    int((~train_matches & ~test_matches).sum())
)

print(
    "Potential training overlap:",
    f"{train_matches.mean() * 100:.2f}%"
)

print("\nAudit complete.")
print(
    "Note: signatures compare model features and attackType, "
    "not unique original flow IDs."
)

