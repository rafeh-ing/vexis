
"""Shared access and validation for daily EPSS datasets."""
import datetime as dt
import gzip

import pandas as pd

from vexis.config import INTERIM, RAW
from vexis.epss_inventory import parse_header

REQUIRED_COLUMNS = {"cve", "epss", "percentile"}


def get_epss_path(day):
    """Return the raw EPSS file path for a date."""
    if isinstance(day, dt.date):
        day = day.isoformat()
    path = RAW / "epss" / f"epss_{day}.csv.gz"
    if not path.is_file():
        raise FileNotFoundError(f"EPSS file not found: {path}")
    return path


def validate_epss_day(df, day=None):
    """Validate an EPSS daily dataframe without silently modifying it."""
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        raise ValueError(f"Missing EPSS columns: {sorted(missing)}")

    if df.empty:
        raise ValueError("EPSS dataset is empty")

    if df["cve"].isna().any():
        raise ValueError("EPSS contains missing CVE identifiers")

    if df["cve"].duplicated().any():
        raise ValueError("EPSS contains duplicate CVE identifiers")

    if not df["cve"].astype(str).str.match(
        r"^CVE-\d{4}-\d{4,}$"
    ).all():
        raise ValueError("EPSS contains malformed CVE identifiers")

    for column in ("epss", "percentile"):
        values = pd.to_numeric(df[column], errors="coerce")
        if values.isna().any():
            raise ValueError(f"EPSS column {column} contains non-numeric values")
        if not values.between(0, 1).all():
            raise ValueError(f"EPSS column {column} contains values outside [0, 1]")

    return df


def load_epss_day(day, validate=True):
    """Load one daily EPSS CSV, retaining its three standard columns."""
    path = get_epss_path(day)

    with gzip.open(path, "rt") as stream:
        header = stream.readline().strip()

    skiprows = 1 if header.startswith("#") else 0
    df = pd.read_csv(path, compression="gzip", skiprows=skiprows)

    if validate:
        validate_epss_day(df, day)

    return df


def load_epss_inventory():
    """Load the previously generated EPSS inventory."""
    path = INTERIM / "epss_inventory.parquet"
    if not path.is_file():
        raise FileNotFoundError(
            f"EPSS inventory not found: {path}. "
            "Run python -m vexis.epss_inventory first."
        )
    return pd.read_parquet(path)


def get_epss_metadata(day):
    """Read the metadata comment without loading the entire dataset."""
    path = get_epss_path(day)
    with gzip.open(path, "rt") as stream:
        header = stream.readline().strip()
    version, score_date = parse_header(header)
    return {"model_version": version, "score_date": score_date}
