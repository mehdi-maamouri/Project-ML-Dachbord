
import pandas as pd

from feature_engineering import behaviour_features


def calculate_in_batches(batches):
    history = pd.DataFrame()
    outputs = []

    for batch in batches:
        combined = pd.concat(
            [history, batch],
            ignore_index=True
        )

        combined = combined.sort_values(
            "Date first seen",
            kind="stable"
        ).reset_index(drop=True)

        behaviour_features(combined)

        # Keep only the newly received records.
        new_rows = combined.iloc[len(history):].copy()
        outputs.append(new_rows)

        # Retain the latest 60-second window.
        latest_window = (
            combined["Date first seen"]
            .dt.floor("60s").max()
        )

        history = combined[
            combined["Date first seen"].dt.floor("60s")
            == latest_window
        ].copy()

    return pd.concat(outputs, ignore_index=True)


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

batches = [
    flows.iloc[:2].copy(),
    flows.iloc[2:3].copy(),
    flows.iloc[3:].copy()
]

reference = flows.copy()
behaviour_features(reference)

result = calculate_in_batches(batches)

columns = [
    "Src_FlowCount",
    "Src_UniqueDstIP",
    "Src_UniqueDstPt",
    "Dst_FlowCount",
    "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

pd.testing.assert_frame_equal(
    reference[columns].reset_index(drop=True),
    result[columns].reset_index(drop=True),
    check_dtype=False
)

print("Reference results:")
print(reference[columns].to_string(index=False))

print("\nBatched results:")
print(result[columns].to_string(index=False))

print("\nALL LIVE STATE TESTS PASSED!")
