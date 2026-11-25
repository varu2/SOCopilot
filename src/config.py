import os
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATASET = os.environ.get("DATASET", "main")

# "main" uses data/ ; any other name uses data/<name>/
SET_DIR = DATA_DIR if DATASET == "main" else DATA_DIR / DATASET
DB_PATH = DATA_DIR / ("results.db" if DATASET == "main" else f"results_{DATASET}.db")