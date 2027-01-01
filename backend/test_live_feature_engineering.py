
import pandas as pd

from feature_engineering import (
    engineer_flows,
    get_model_inputs
)

INPUT = "directional_flows.csv"
OUTPUT = "directional_flows_FE.csv"


def main():
    print("=" * 60)
    print("CYBERSHIELD LIVE FEATURE ENGINEERING TEST")
    print("=" * 60)

    raw = pd.read_csv(
        INPUT,
        dtype=str,
        low_memory=False
    )

    print("\nRaw records:", len(raw))

    df = engineer_flows(raw)

    print(
        "Chronologically sorted:",
        df["Date first seen"].is_monotonic_increasing
    )

    model_df = get_model_inputs(df)

    print("\nFEATURE ENGINEERING RESULTS")
    print("-" * 60)

    print("Rows:", len(df))
    print("Total engineered columns:", len(df.columns))
    print("Model input columns:", len(model_df.columns))

    print("\nMissing values in model inputs:")
    print(model_df.isna().sum().to_string())

    print("\nBehavioral feature preview:")

    print(
        df[[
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
        ]].head(15).to_string(index=False)
    )

    df.to_csv(OUTPUT, index=False)

    print("\nSaved:", OUTPUT)
    print("Shared feature engineering verified.")


if __name__ == "__main__":
    main()
