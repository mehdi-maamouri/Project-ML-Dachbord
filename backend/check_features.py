from pathlib import Path
from collections import Counter
import pyarrow.parquet as pq

MODEL_COLS = [
    "Duration", "Proto", "Src Pt", "Dst Pt", "Packets",
    "Bytes", "Flows", "Flags", "Tos",
    "BytesPerPacket", "PacketsPerSecond", "BytesPerSecond",
    "IsZeroDuration", "Src Pt_WellKnown", "Dst Pt_WellKnown",
    "Src_PortCategory", "Dst_PortCategory", "Dst_CommonService",
    "SamePort", "Flag_URG", "Flag_ACK", "Flag_PSH",
    "Flag_RST", "Flag_SYN", "Flag_FIN", "FlagCount", "SynOnly",
    "Src_FlowCount", "Src_UniqueDstIP", "Src_UniqueDstPt",
    "Dst_FlowCount", "Dst_UniqueSrcIP", "Src_PortScanRatio"
]

files = [
    Path("data/CIDDS-001-external-week1_FE.parquet"),
    Path("data/CIDDS-001-internal-week1_FE.parquet")
]

for path in files:
    print("\n" + "=" * 65)
    print("FEATURE QUALITY CHECK:", path.name)
    print("=" * 65)

    pf = pq.ParquetFile(path)
    available = set(pf.schema_arrow.names)

    missing = [c for c in MODEL_COLS if c not in available]
    print("Missing model columns:", missing or "None")

    columns = ["class", "attackType"] + [
        c for c in MODEL_COLS if c in available
    ]

    nulls = Counter()
    classes = Counter()
    attack_types = Counter()
    rows = 0

    for batch in pf.iter_batches(batch_size=100000, columns=columns):
        rows += batch.num_rows

        for name in MODEL_COLS:
            if name in batch.schema.names:
                nulls[name] += batch.column(
                    batch.schema.get_field_index(name)
                ).null_count

        for name, counter in [
            ("class", classes),
            ("attackType", attack_types)
        ]:
            if name in batch.schema.names:
                counter.update(
                    str(x) for x in batch.column(
                        batch.schema.get_field_index(name)
                    ).to_pylist()
                )

    print("Rows checked:", f"{rows:,}")

    print("\nMISSING VALUES:")
    for name in MODEL_COLS:
        if name in available:
            print(f"{name}: {nulls[name]:,}")

    print("\nCLASS LABELS:")
    for name, count in classes.most_common():
        print(f"{name}: {count:,}")

    print("\nATTACK TYPES (top 20):")
    for name, count in attack_types.most_common(20):
        print(f"{name}: {count:,}")

print("\nFEATURE QUALITY CHECK COMPLETED.")
