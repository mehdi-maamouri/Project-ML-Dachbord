from pathlib import Path
from collections import Counter

import pyarrow as pa
import pyarrow.parquet as pq
import pyarrow.csv as pacsv
import numpy as np

source = Path("data/CIDDS-001-internal-week1_FE.parquet")
output = Path("data/cidds_internal_sample.csv")

if not source.exists():
    raise FileNotFoundError(f"Dataset not found: {source}")

columns = [
    "Duration", "Proto", "Src Pt", "Dst Pt", "Packets",
    "Bytes", "Flows", "Flags", "Tos",
    "BytesPerPacket", "PacketsPerSecond", "BytesPerSecond",
    "IsZeroDuration", "Src Pt_WellKnown", "Dst Pt_WellKnown",
    "Src_PortCategory", "Dst_PortCategory", "Dst_CommonService",
    "SamePort", "Flag_URG", "Flag_ACK", "Flag_PSH",
    "Flag_RST", "Flag_SYN", "Flag_FIN", "FlagCount", "SynOnly",
    "Src_FlowCount", "Src_UniqueDstIP", "Src_UniqueDstPt",
    "Dst_FlowCount", "Dst_UniqueSrcIP", "Src_PortScanRatio",
    "attackType"
]

parquet = pq.ParquetFile(source)

missing = [c for c in columns if c not in parquet.schema.names]
if missing:
    raise ValueError(f"Missing columns: {missing}")

rng = np.random.default_rng(42)
sampled_batches = []

print("Reading internal dataset in batches...")

for batch_number, batch in enumerate(
    parquet.iter_batches(batch_size=50000, columns=columns)
):
    count = min(100, batch.num_rows)

    indices = np.sort(
        rng.choice(batch.num_rows, size=count, replace=False)
    )

    sampled_batches.append(
        batch.take(pa.array(indices))
    )

    if (batch_number + 1) % 25 == 0:
        print(f"Processed {batch_number + 1} batches...")

sample = pa.Table.from_batches(sampled_batches)

pacsv.write_csv(sample, output)

labels = Counter(sample.column("attackType").to_pylist())

print("\nCSV CREATED SUCCESSFULLY")
print("Output:", output.resolve())
print("Rows:", sample.num_rows)
print("Model features:", len(columns) - 1)
print("\nGround-truth attackType distribution:")

for label, count in sorted(labels.items()):
    print(f"{label}: {count}")

print("\nFile size:", round(output.stat().st_size / (1024 * 1024), 2), "MB")
