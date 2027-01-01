
import numpy as np
import pandas as pd


# ============================================================
# CYBERSHIELD SHARED FEATURE ENGINEERING
# Based on CIDDS001_Detection_Pipeline_v3.ipynb
# ============================================================

WINDOW = "60s"

NUMERIC_RAW = [
    "Duration", "Src Pt", "Dst Pt",
    "Packets", "Bytes", "Flows", "Tos"
]

COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 110,
    123, 143, 443, 445, 993, 995,
    3306, 3389, 8080
]

TCP_FLAGS = {
    "U": "URG",
    "A": "ACK",
    "P": "PSH",
    "R": "RST",
    "S": "SYN",
    "F": "FIN"
}

PRIVATE_RE = (
    r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"
)

MODEL_COLUMNS = [
    "Duration", "Proto", "Src Pt", "Dst Pt",
    "Packets", "Bytes", "Flows", "Flags", "Tos",
    "BytesPerPacket", "PacketsPerSecond", "BytesPerSecond",
    "IsZeroDuration", "Src Pt_WellKnown", "Dst Pt_WellKnown",
    "Src_PortCategory", "Dst_PortCategory",
    "Dst_CommonService", "SamePort",
    "Flag_URG", "Flag_ACK", "Flag_PSH",
    "Flag_RST", "Flag_SYN", "Flag_FIN",
    "FlagCount", "SynOnly",
    "Src_FlowCount", "Src_UniqueDstIP",
    "Src_UniqueDstPt", "Dst_FlowCount",
    "Dst_UniqueSrcIP", "Src_PortScanRatio"
]


# ============================================================
# 1. PARSE SI NUMBERS
# ============================================================

def parse_si_number(s):
    s = s.astype("string").str.strip()

    mult = (
        s.str.extract(r"([KMGkmg])$")[0]
        .str.upper()
        .map({"K": 1e3, "M": 1e6, "G": 1e9})
        .astype("float64")
        .fillna(1.0)
    )

    num = pd.to_numeric(
        s.str.replace(r"\s*[KMGkmg]$", "", regex=True),
        errors="coerce"
    )

    return num.astype("float64") * mult


# ============================================================
# 2. CLEAN RAW DATA TYPES
# ============================================================

def clean_types(df):
    df = df.copy()

    df.columns = [c.strip() for c in df.columns]

    for c in NUMERIC_RAW:
        df[c] = parse_si_number(df[c])

    for c in [
        "Proto",
        "Flags",
        "Src IP Addr",
        "Dst IP Addr"
    ]:
        df[c] = df[c].astype("string").str.strip()

    df["Date first seen"] = pd.to_datetime(
        df["Date first seen"],
        errors="coerce"
    )

    return df


# ============================================================
# 3. BEHAVIORAL FEATURES
# ============================================================

def behaviour_features(df):
    win = (
        df["Date first seen"]
        .dt.floor(WINDOW)
        .fillna(pd.Timestamp("1970-01-01"))
    )

    tmp = pd.DataFrame({
        "w": win,
        "s": df["Src IP Addr"].fillna("?"),
        "d": df["Dst IP Addr"].fillna("?"),
        "p": df["Dst Pt"].fillna(-1)
    }, index=df.index)

    def running_unique(key, value):
        first = (
            ~tmp.duplicated(["w", key, value])
        ).astype("int32")

        return first.groupby(
            [tmp["w"], tmp[key]]
        ).cumsum()

    df["Src_FlowCount"] = (
        tmp.groupby(["w", "s"]).cumcount() + 1
    )

    df["Src_UniqueDstIP"] = running_unique("s", "d")
    df["Src_UniqueDstPt"] = running_unique("s", "p")

    df["Dst_FlowCount"] = (
        tmp.groupby(["w", "d"]).cumcount() + 1
    )

    df["Dst_UniqueSrcIP"] = running_unique("d", "s")

    df["Src_PortScanRatio"] = (
        df["Src_UniqueDstPt"] / df["Src_FlowCount"]
    )

    return win


# ============================================================
# 4. ROW-LEVEL FEATURES
# ============================================================

def row_features(df):
    ts = df["Date first seen"]

    df["Hour"] = ts.dt.hour
    df["DayOfWeek"] = ts.dt.dayofweek

    df["IsWeekend"] = (
        df["DayOfWeek"].ge(5).astype("int8")
    )

    df["IsNight"] = (
        (df["Hour"] < 6) | (df["Hour"] >= 22)
    ).astype("int8")

    for name, col, period in [
        ("Hour", "Hour", 24),
        ("DoW", "DayOfWeek", 7)
    ]:
        df[f"{name}_sin"] = np.sin(
            2 * np.pi * df[col] / period
        )

        df[f"{name}_cos"] = np.cos(
            2 * np.pi * df[col] / period
        )

    duration = df["Duration"].replace(0, np.nan)

    df["BytesPerPacket"] = (
        df["Bytes"] / df["Packets"].replace(0, np.nan)
    )

    df["PacketsPerSecond"] = df["Packets"] / duration
    df["BytesPerSecond"] = df["Bytes"] / duration

    df["IsZeroDuration"] = (
        df["Duration"].eq(0).astype("int8")
    )

    for side in ["Src", "Dst"]:
        pt = df[f"{side} Pt"]

        df[f"{side} Pt_WellKnown"] = (
            pt.between(0, 1023).astype("int8")
        )

        df[f"{side}_PortCategory"] = (
            pd.cut(
                pt,
                [-1, 1023, 49151, 65535],
                labels=False
            )
            .astype("float64")
            .fillna(-1)
        )

    df["Dst_CommonService"] = (
        df["Dst Pt"].isin(COMMON_PORTS).astype("int8")
    )

    df["SamePort"] = (
        df["Src Pt"].eq(df["Dst Pt"]).astype("int8")
    )

    flags = df["Flags"].fillna("")

    for letter, name in TCP_FLAGS.items():
        df[f"Flag_{name}"] = (
            flags.str.contains(letter, regex=False)
            .astype("int8")
        )

    df["FlagCount"] = (
        df[[f"Flag_{n}" for n in TCP_FLAGS.values()]]
        .sum(axis=1)
        .astype("int8")
    )

    df["SynOnly"] = (
        df["Flag_SYN"].eq(1) &
        df["Flag_ACK"].eq(0)
    ).astype("int8")

    src = df["Src IP Addr"].fillna("")
    dst = df["Dst IP Addr"].fillna("")

    df["Src_IsPrivate"] = (
        src.str.match(PRIVATE_RE).astype("int8")
    )

    df["Dst_IsPrivate"] = (
        dst.str.match(PRIVATE_RE).astype("int8")
    )

    s24 = src.str.extract(r"^(\d+\.\d+\.\d+)\.")[0]
    d24 = dst.str.extract(r"^(\d+\.\d+\.\d+)\.")[0]

    df["SameSubnet24"] = (
        (s24 == d24).fillna(False).astype("int8")
    )

    for c in df.columns:
        if (
            pd.api.types.is_numeric_dtype(df[c])
            and df[c].dtype != np.int8
        ):
            df[c] = df[c].astype("float64")

    return df


# ============================================================
# 5. COMPLETE FEATURE ENGINEERING PIPELINE
# ============================================================

def engineer_flows(df):
    """
    Prepare raw directional flow records for CyberShield.

    Input:
        Raw flow DataFrame containing the CIDDS-compatible
        raw columns.

    Output:
        DataFrame containing engineered features and
        the exact 33 model input columns.

    Note:
        Behavioral features require chronological processing.
        This function sorts the supplied records before
        calculating them. It does not maintain history
        between separate calls.
    """

    df = clean_types(df)

    df = df.sort_values(
        "Date first seen",
        kind="stable"
    ).reset_index(drop=True)

    behaviour_features(df)

    df = row_features(df)

    missing_columns = [
        col for col in MODEL_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing model columns: {missing_columns}"
        )

    return df


def get_model_inputs(df):
    """
    Return model inputs in the exact trained-model order.
    """

    missing_columns = [
        col for col in MODEL_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing model columns: {missing_columns}"
        )

    return df[MODEL_COLUMNS].copy()
