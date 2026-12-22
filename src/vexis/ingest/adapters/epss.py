"""Convert validated daily EPSS datasets into VEXIS evidence records."""
import csv
import datetime as dt
import hashlib
from pathlib import Path

import pandas as pd

from vexis.config import ROOT, RAW
from vexis.epss_data import (
    get_epss_metadata,
    get_epss_path,
    load_epss_day,
)
from vexis.ingest.records import EvidenceRecord


def get_epss_provenance(path):
    """Retrieve and verify raw-file provenance from the EPSS manifest."""
    manifest = RAW / "MANIFEST.csv"

    if not manifest.is_file():
        raise FileNotFoundError(f"EPSS manifest not found: {manifest}")

    target = Path(path).resolve()

    with manifest.open(newline="") as stream:
        matches = [
            row for row in csv.DictReader(stream)
            if row.get("source") == "epss"
            and row.get("path")
            and Path(row["path"]).resolve() == target
        ]

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one EPSS manifest entry for {target}; "
            f"found {len(matches)}"
        )

    entry = matches[0]

    if entry["status"] != "200":
        raise ValueError(
            f"EPSS manifest status is not 200: {entry['status']}"
        )

    if not entry.get("sha256"):
        raise ValueError("EPSS manifest entry has no SHA-256")

    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    actual_sha256 = digest.hexdigest()

    if actual_sha256 != entry["sha256"]:
        raise ValueError("EPSS raw file SHA-256 does not match manifest")

    retrieved_at = pd.Timestamp(entry["fetched_at_utc"])

    if pd.isna(retrieved_at) or retrieved_at.tzinfo is None:
        raise ValueError(
            "Manifest fetched_at_utc must be a valid timezone-aware timestamp"
        )

    if not entry.get("url"):
        raise ValueError("EPSS manifest entry has no source URL")

    return {
        "source_url": entry["url"],
        "source_sha256": actual_sha256,
        "retrieved_at": retrieved_at.to_pydatetime(),
    }


def load_epss_records(day):
    """Load one EPSS day and return one evidence record per CVE.

    score_date is the source scoring timestamp, not a publication timestamp.
    Retrieval time and file hash come from the verified raw manifest.
    """
    if isinstance(day, dt.datetime):
        day = day.date()
    if isinstance(day, dt.date):
        day = day.isoformat()

    df = load_epss_day(day, validate=True)
    metadata = get_epss_metadata(day)
    path = get_epss_path(day)
    provenance = get_epss_provenance(path)

    score_date = metadata.get("score_date")
    source_time = None

    if score_date:
        try:
            timestamp = pd.Timestamp(score_date)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid EPSS score_date") from exc

        if pd.isna(timestamp) or timestamp.tzinfo is None:
            raise ValueError(
                "EPSS score_date must be a valid timezone-aware timestamp"
            )

        source_time = timestamp.to_pydatetime()

    source_ref = path.resolve().relative_to(ROOT.resolve()).as_posix()

    records = []

    for row in df.itertuples(index=False):
        records.append(
            EvidenceRecord(
                source="epss",
                record_type="epss_score",
                entity_id=str(row.cve),
                source_time=source_time,
                source_time_type="score_generation_time",
                source_ref=source_ref,
                source_url=provenance["source_url"],
                source_sha256=provenance["source_sha256"],
                retrieved_at=provenance["retrieved_at"],
                payload={
                    "epss": float(row.epss),
                    "percentile": float(row.percentile),
                    "model_version": metadata.get("model_version"),
                    "score_date": score_date,
                },
            )
        )

    return records
