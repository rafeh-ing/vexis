"""Inventory of downloaded EPSS files: model version, dates, size, distribution stats."""
import gzip

import pandas as pd

from vexis.config import INTERIM, RAW

NO_HEADER = "no_header"


def parse_header(line):
    """Return (model_version, score_date). Files without a '#' comment line give NO_HEADER."""
    if not line.startswith("#"):
        return NO_HEADER, None
    parts = dict(kv.split(":", 1) for kv in line.lstrip("#").split(",") if ":" in kv)
    return parts.get("model_version", NO_HEADER), parts.get("score_date")


def build(force=False):
    out = INTERIM / "epss_inventory.parquet"
    if out.exists() and not force:
        return pd.read_parquet(out)
    INTERIM.mkdir(parents=True, exist_ok=True)
    rows = []
    for p in sorted((RAW / "epss").glob("epss_*.csv.gz")):
        with gzip.open(p, "rt") as g:
            header = g.readline().strip()
        version, score_date = parse_header(header)
        skip = 1 if header.startswith("#") else 0
        df = pd.read_csv(p, skiprows=skip, usecols=["cve", "epss"])
        rows.append({
            "file_date": p.name[5:15],
            "model_version": version,
            "score_date": score_date,
            "n_rows": len(df),
            "n_dupe": int(df["cve"].duplicated().sum()),
            "mean": df["epss"].mean(),
            "median": df["epss"].median(),
            "p99": df["epss"].quantile(0.99),
            "share_ge_01": (df["epss"] >= 0.1).mean(),
        })
    inv = pd.DataFrame(rows)
    inv.to_parquet(out)
    return inv
