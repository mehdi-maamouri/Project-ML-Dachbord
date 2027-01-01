
import pandas as pd

from live_behavioral_state import BehavioralState
from feature_engineering import (
    row_features,
    get_model_inputs,
    MODEL_COLUMNS
)

print("=" * 65)
print("CYBERSHIELD FULL LIVE FEATURE PIPELINE TEST")
print("=" * 65)

# Simulated raw directional flows.
flows = pd.DataFrame({
    "Date first seen": pd.to_datetime([
        "2026-12-27 20:06:10",
        "2026-12-27 20:06:20",
        "2026-12-27 20:06:30",
        "2026-12-27 20:07:05",
        "2026-12-27 20:07:15",
    ]),
    "Duration": [1.2, 0.5, 2.0, 0.0, 1.5],
    "Proto": ["TCP", "TCP", "TCP", "UDP", "TCP"],
    "Src IP Addr": ["192.168.1.10"] * 5,
    "Src Pt": [50001, 50002, 50003, 50004, 50005],
    "Dst IP Addr": [
        "8.8.8.8", "1.1.1.1", "9.9.9.9",
        "4.4.4.4", "5.5.5.5"
    ],
    "Dst Pt": [80, 443, 8080, 53, 22],
    "Packets": [10, 5, 20, 1, 15],
    "Bytes": [1200, 600, 2400, 100, 1800],
    "Flows": [1] * 5,
    "Flags": [".AP.S.", ".AP...", ".A....", "", ".A.S.."],
    "Tos": [0] * 5
})

state = BehavioralState(allowed_lateness_seconds=2)

# Process records in batches.
outputs = []

for start in [0, 2, 4]:
    batch = flows.iloc[start:start + 2].copy()

    result = state.process_batch(batch)

    if not result.empty:
        outputs.append(result)

# Flush buffered records.
remaining = state.flush()

if not remaining.empty:
    outputs.append(remaining)

behavioral = pd.concat(outputs, ignore_index=True)

print("\nBehavioral features calculated:")
behavior_columns = [
    "Src_FlowCount",
    "Src_UniqueDstIP",
    "Src_UniqueDstPt",
    "Dst_FlowCount",
    "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

print(behavioral[behavior_columns].to_string(index=False))

# Calculate row-level features.
engineered = row_features(behavioral.copy())

# Extract exact trained model inputs.
model_inputs = get_model_inputs(engineered)

print("\nFINAL MODEL INPUT:")
print("Rows:", len(model_inputs))
print("Columns:", len(model_inputs.columns))

assert len(model_inputs) == 5
assert len(model_inputs.columns) == 33
assert list(model_inputs.columns) == MODEL_COLUMNS

print("\nMODEL COLUMN VALIDATION: PASSED")

print("\nMISSING VALUES:")
print(model_inputs.isna().sum()[lambda x: x > 0])

print("\nFINAL RESULT:")
print("ALL 33 MODEL FEATURES GENERATED SUCCESSFULLY!")
