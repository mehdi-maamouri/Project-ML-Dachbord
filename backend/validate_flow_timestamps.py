
import pandas as pd

df = pd.read_csv("directional_flows.csv")

# Parse timestamps
df["Date first seen"] = pd.to_datetime(
    df["Date first seen"],
    errors="coerce"
)

print("=" * 60)
print("TIMESTAMP AND FLOW VALIDATION")
print("=" * 60)

print("\nINVALID TIMESTAMPS:")
print(df["Date first seen"].isna().sum())

print("\nCAPTURE TIME RANGE:")
print("First:", df["Date first seen"].min())
print("Last: ", df["Date first seen"].max())

print("\nORIGINAL ORDER:")
print("Chronologically sorted:",
      df["Date first seen"].is_monotonic_increasing)

# Sort chronologically
df = df.sort_values(
    "Date first seen"
).reset_index(drop=True)

print("\nAFTER SORTING:")
print("Chronologically sorted:",
      df["Date first seen"].is_monotonic_increasing)

print("\nPROTOCOLS:")
print(df["Proto"].value_counts())

print("\nPORT RANGE:")
print("Minimum:", min(df["Src Pt"].min(), df["Dst Pt"].min()))
print("Maximum:", max(df["Src Pt"].max(), df["Dst Pt"].max()))

print("\nTOS RANGE:")
print("Minimum:", df["Tos"].min())
print("Maximum:", df["Tos"].max())

print("\nNEGATIVE DURATIONS:")
print((df["Duration"] < 0).sum())

print("\nZERO-DURATION FLOWS:")
print((df["Duration"] == 0).sum())

print("\nFIRST 10 CHRONOLOGICAL RECORDS:")
print(
    df[["Date first seen", "Proto", "Src IP Addr",
        "Dst IP Addr", "Duration", "Packets"]]
    .head(10)
    .to_string(index=False)
)
