import csv
import datetime as dt
import hashlib

import pandas as pd
import pytest

from vexis.ingest.adapters import epss


URL = "https://epss.empiricalsecurity.com/epss_scores-2025-03-17.csv.gz"
SCORE_DATE = "2025-03-17T12:55:00Z"
FETCHED_AT = "2026-12-03T21:38:22.270835+00:00"


def write_manifest(directory, path, entries=None):
    directory.mkdir(parents=True, exist_ok=True)
    manifest = directory / "MANIFEST.csv"

    fields = [
        "source", "url", "fetched_at_utc", "path",
        "sha256", "bytes", "status", "note",
    ]

    with manifest.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for entry in entries or []:
            writer.writerow(entry)

    return manifest


def manifest_entry(path, digest):
    return {
        "source": "epss",
        "url": URL,
        "fetched_at_utc": FETCHED_AT,
        "path": str(path),
        "sha256": digest,
        "bytes": str(path.stat().st_size),
        "status": "200",
        "note": "#model_version:v2025.03.14,score_date:" + SCORE_DATE,
    }


def test_get_epss_provenance(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss_2025-03-17.csv.gz"
    path.write_bytes(b"test EPSS source content")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    write_manifest(raw, path, [manifest_entry(path, digest)])
    monkeypatch.setattr(epss, "RAW", raw)

    provenance = epss.get_epss_provenance(path)

    assert provenance["source_url"] == URL
    assert provenance["source_sha256"] == digest
    assert provenance["retrieved_at"].isoformat() == FETCHED_AT


def test_hash_mismatch_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss.csv.gz"
    path.write_bytes(b"actual content")

    entry = manifest_entry(path, "0" * 64)
    write_manifest(raw, path, [entry])
    monkeypatch.setattr(epss, "RAW", raw)

    with pytest.raises(ValueError, match="SHA-256"):
        epss.get_epss_provenance(path)


def test_missing_manifest_entry_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss.csv.gz"
    path.write_bytes(b"content")

    write_manifest(raw, path, [])
    monkeypatch.setattr(epss, "RAW", raw)

    with pytest.raises(ValueError, match="found 0"):
        epss.get_epss_provenance(path)


def test_duplicate_manifest_entries_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss.csv.gz"
    path.write_bytes(b"content")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    entry = manifest_entry(path, digest)
    write_manifest(raw, path, [entry, entry])
    monkeypatch.setattr(epss, "RAW", raw)

    with pytest.raises(ValueError, match="found 2"):
        epss.get_epss_provenance(path)


def test_non_200_manifest_status_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss.csv.gz"
    path.write_bytes(b"content")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    entry = manifest_entry(path, digest)
    entry["status"] = "403"
    write_manifest(raw, path, [entry])
    monkeypatch.setattr(epss, "RAW", raw)

    with pytest.raises(ValueError, match="status is not 200"):
        epss.get_epss_provenance(path)


def test_load_epss_records(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss_2025-03-17.csv.gz"
    path.write_bytes(b"test EPSS source content")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    write_manifest(raw, path, [manifest_entry(path, digest)])

    monkeypatch.setattr(epss, "RAW", raw)
    monkeypatch.setattr(epss, "ROOT", tmp_path)

    monkeypatch.setattr(
        epss, "load_epss_day",
        lambda day, validate: pd.DataFrame({
            "cve": ["CVE-2025-1234", "CVE-2025-5678"],
            "epss": [0.1, 0.9],
            "percentile": [0.5, 0.99],
        }),
    )
    monkeypatch.setattr(
        epss, "get_epss_metadata",
        lambda day: {
            "model_version": "v2025.03.14",
            "score_date": SCORE_DATE,
        },
    )
    monkeypatch.setattr(epss, "get_epss_path", lambda day: path)

    records = epss.load_epss_records("2025-03-17")

    assert len(records) == 2

    first = records[0]
    assert first.source == "epss"
    assert first.record_type == "epss_score"
    assert first.entity_id == "CVE-2025-1234"
    assert first.source_time_type == "score_generation_time"
    assert first.source_time.isoformat() == "2025-03-17T12:55:00+00:00"
    assert first.retrieved_at.isoformat() == FETCHED_AT
    assert first.source_ref == "raw/epss_2025-03-17.csv.gz"
    assert first.source_url == URL
    assert first.source_sha256 == digest
    assert first.payload["epss"] == pytest.approx(0.1)
    assert first.payload["percentile"] == pytest.approx(0.5)
    assert first.payload["model_version"] == "v2025.03.14"


def test_invalid_score_timestamp_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    path = raw / "epss.csv.gz"
    path.write_bytes(b"content")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    write_manifest(raw, path, [manifest_entry(path, digest)])

    monkeypatch.setattr(epss, "RAW", raw)
    monkeypatch.setattr(epss, "ROOT", tmp_path)
    monkeypatch.setattr(epss, "get_epss_path", lambda day: path)
    monkeypatch.setattr(
        epss, "load_epss_day",
        lambda day, validate: pd.DataFrame({
            "cve": ["CVE-2025-1234"],
            "epss": [0.1],
            "percentile": [0.5],
        }),
    )
    monkeypatch.setattr(
        epss, "get_epss_metadata",
        lambda day: {
            "model_version": "v2025.03.14",
            "score_date": "2025-03-17T12:55:00",
        },
    )

    with pytest.raises(ValueError, match="timezone-aware"):
        epss.load_epss_records("2025-03-17")
