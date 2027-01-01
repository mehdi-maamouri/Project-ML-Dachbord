
import pandas as pd

from feature_engineering import behaviour_features

flows = pd.DataFrame({
    "Date first seen": pd.to_datetime([
        "2026-12-27 20:06:10",
        "2026-12-27 20:06:20",
        "2026-12-27 20:06:30",
        "2026-12-27 20:07:05",
    ]),
    "Src IP Addr": [
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.10",
    ],
    "Dst IP Addr": [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
        "4.4.4.4",
    ],
    "Dst Pt": [80, 443, 8080, 22]
})

# Reference: process everything together.
reference = flows.copy()
behaviour_features(reference)

# Test: process in two batches, carrying the previous
# window's raw records into the next batch.
batch1 = flows.iloc[:2].copy()
behaviour_features(batch1)

carry = batch1.copy()

batch2 = pd.concat(
    [carry, flows.iloc[2:].copy()],
    ignore_index=True
)

batch2 = batch2.sort_values(
    "Date first seen",
    kind="stable"
).reset_index(drop=True)

behaviour_features(batch2)

# Keep only the newly arrived records.
batch2_new = batch2.iloc[len(carry):].copy()

combined = pd.concat(
    [batch1, batch2_new],
    ignore_index=True
).reset_index(drop=True)

columns = [
    "Src_FlowCount",
    "Src_UniqueDstIP",
    "Src_UniqueDstPt",
    "Dst_FlowCount",
    "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

print("REFERENCE:")
print(reference[columns].to_string(index=False))

print("\nBATCHED:")
print(combined[columns].to_string(index=False))

print("\nCOMPARISON:")
for col in columns:
    equal = (
        reference[col].reset_index(drop=True)
        .equals(combined[col].reset_index(drop=True))
    )
    print(f"{col}: {'PASS' if equal else 'FAIL'}")
    assert equal, f"Mismatch in {col}"

print("\nALL BATCH COMPARISON TESTS PASSED!")
