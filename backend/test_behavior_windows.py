
import pandas as pd

from feature_engineering import behaviour_features

df = pd.DataFrame({
    "Date first seen": pd.to_datetime([
        "2026-12-27 20:06:59.500",
        "2026-12-27 20:06:59.700",
        "2026-12-27 20:07:00.100",
        "2026-12-27 20:07:00.200",
        "2026-12-27 20:07:00.300",
    ]),
    "Src IP Addr": [
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.20",
    ],
    "Dst IP Addr": [
        "8.8.8.8",
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "9.9.9.9",
    ],
    "Dst Pt": [80, 80, 80, 443, 443]
})

df = df.sort_values("Date first seen").reset_index(drop=True)

behaviour_features(df)

columns = [
    "Date first seen",
    "Src IP Addr",
    "Dst IP Addr",
    "Dst Pt",
    "Src_FlowCount",
    "Src_UniqueDstIP",
    "Src_UniqueDstPt",
    "Dst_FlowCount",
    "Dst_UniqueSrcIP",
    "Src_PortScanRatio"
]

print(df[columns].to_string(index=False))

# Expected source counters:
assert df["Src_FlowCount"].tolist() == [1, 2, 1, 2, 1]
assert df["Src_UniqueDstIP"].tolist() == [1, 2, 1, 2, 1]
assert df["Src_UniqueDstPt"].tolist() == [1, 1, 1, 2, 1]

# Expected destination counters:
assert df["Dst_FlowCount"].tolist() == [1, 1, 1, 1, 2]
assert df["Dst_UniqueSrcIP"].tolist() == [1, 1, 1, 1, 2]

print("\nALL 60-SECOND WINDOW TESTS PASSED!")
