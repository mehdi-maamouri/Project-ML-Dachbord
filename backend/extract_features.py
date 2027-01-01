import json
from pathlib import Path

notebook = Path("../CIDDS001_Detection_Pipeline_v3.ipynb")

with notebook.open("r", encoding="utf-8") as f:
    data = json.load(f)

keywords = [
    "Src_PortCategory",
    "Dst_PortCategory",
    "Dst_CommonService",
    "PortCategory",
    "CommonService"
]

for index, cell in enumerate(data["cells"]):
    if cell["cell_type"] != "code":
        continue

    source = "".join(cell["source"])

    if any(word in source for word in keywords):
        print("\n" + "=" * 80)
        print(f"CELL {index}")
        print("=" * 80)
        print(source)

