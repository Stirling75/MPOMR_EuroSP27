"""Read a regenerated JSON file or its bundled gzip certificate."""
import gzip
import json
from pathlib import Path


def load_json(name):
    path = Path(name)
    if path.exists():
        return json.loads(path.read_text())
    with gzip.open(str(path) + ".gz", "rt", encoding="utf-8") as handle:
        return json.load(handle)
