import json
from pathlib import Path

p = Path("../CIDDS001_Detection_Pipeline_v3.ipynb")
data = json.loads(p.read_text(encoding="utf-8"))

keywords = [
    "def make_preprocessor",
    "ColumnTransformer",
    "LGBMClassifier",
    "XGBClassifier",
    "FAMILY",
    "families",
    "family_map",
    "classification_report",
    "LabelEncoder"
]

for i, cell in enumerate(data["cells"]):
    if cell["cell_type"] != "code":
        continue

    src = "".join(cell["source"])

    if any(k in src for k in keywords):
        print("\n" + "=" * 80)
        print("CELL", i)
        print("=" * 80)
        print(src)
