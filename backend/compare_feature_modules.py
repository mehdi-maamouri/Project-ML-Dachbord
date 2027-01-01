
import pandas as pd

import feature_engineering as shared
import test_live_feature_engineering as original

print("=" * 65)
print("CYBERSHIELD FEATURE MODULE COMPARISON")
print("=" * 65)

# Load raw flows once.
raw = pd.read_csv(
    "directional_flows.csv",
    dtype=str,
    low_memory=False
)

print("Raw records:", len(raw))

# Original implementation.
df_original = original.clean_types(raw.copy())

df_original = df_original.sort_values(
    "Date first seen",
    kind="stable"
).reset_index(drop=True)

original.behaviour_features(df_original)
df_original = original.row_features(df_original)

# New shared implementation.
df_shared = shared.engineer_flows(raw.copy())

# Compare all 33 model inputs.
model_original = df_original[original.MODEL_COLUMNS]
model_shared = shared.get_model_inputs(df_shared)

print("\nMODEL INPUT COMPARISON")
print("-" * 65)

print("Original rows:", len(model_original))
print("Shared rows:", len(model_shared))

assert len(model_original) == len(model_shared)

pd.testing.assert_frame_equal(
    model_original.reset_index(drop=True),
    model_shared.reset_index(drop=True),
    check_dtype=True,
    check_exact=True
)

print("All 33 model columns: IDENTICAL")

# Compare all generated columns.
common_columns = [
    c for c in df_original.columns
    if c in df_shared.columns
]

pd.testing.assert_frame_equal(
    df_original[common_columns].reset_index(drop=True),
    df_shared[common_columns].reset_index(drop=True),
    check_dtype=True,
    check_exact=True
)

print("All common engineered columns: IDENTICAL")

print("\nALL COMPARISON TESTS PASSED!")
