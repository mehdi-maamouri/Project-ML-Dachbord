
import pandas as pd

from feature_engineering import behaviour_features
from live_behavioral_state import BehavioralState


flows = pd.DataFrame({
    "Date first seen": pd.to_datetime([
        "2026-12-27 20:06:10",
        "2026-12-27 20:06:20",
        "2026-12-27 20:06:30",
        "2026-12-27 20:07:05",
        "2026-12-27 20:07:15",
    ]),
    "Src IP Addr": [
        "192.168.1.10",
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
        "5.5.5.5",
    ],
    "Dst Pt": [80, 443, 8080, 22, 53]
})

# Calculate reference results in one operation.
reference = flows.copy()
behaviour_features(reference)

# Process the same records using persistent state.
state = BehavioralState(allowed_lateness_seconds=2)

batches = [
    flows.iloc[:2].copy(),
    flows.iloc[2:3].copy(),
    flows.iloc[3:].copy()
]

outputs = []

for number, batch in enumerate(batches, start=1):
    result = state.process_batch(batch)
    outputs.append(result)

    print(f"Batch {number}: {len(result)} records processed")
    print(f"History retained: {len(state.history)}")

# Process the final buffered records.
final_output = state.flush()
outputs.append(final_output)

combined = pd.concat(outputs, ignore_index=True)

columns = [
    "Src_FlowCount",
    "Src_UniqueDstIP",
    "Src_UniqueDstPt",
    "Dst_FlowCount",
    "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

print("\nREFERENCE:")
print(reference[columns].to_string(index=False))

print("\nACTUAL STATE:")
print(combined[columns].to_string(index=False))

pd.testing.assert_frame_equal(
    reference[columns].reset_index(drop=True),
    combined[columns].reset_index(drop=True),
    check_dtype=False
)

print("\nALL PERSISTENT STATE TESTS PASSED!")
