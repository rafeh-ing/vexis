import csv
import hashlib
import json
from datetime import datetime, timezone

import pytest

from vexis.ingest.adapters.nvd_history import (
    get_nvd_history_provenance,
    load_nvd_history_records,
)


CVE = "CVE-2025-12345"
EVENT_ID = "F8BCF4CE-3B21-4994-A621-80C7C205764A"
FETCHED_AT = "2026-12-23T15:25:21.682579+00:00"


def make_event(
    *,
    cve=CVE,
    event_id=EVENT_ID,
    created="2025-01-15T12:30:45.123",
):
    return {
        "change": {
            "created": created,
            "cveChangeId": event_id,
            "cveId": cve,
            "details": [
                {
                    "action": "Changed",
                    "type": "Description",
                    "oldValue": "Old description",
                    "newValue": "New description",
                }
            ],
            "eventName": "CVE Modified",
            "sourceIdentifier": "security@example.org",
        }
    }


def write_fixture(tmp_path, events, *, cve=CVE, fetched_at=FETCHED_AT):
    artifact = tmp_path / "data/raw/nvd_history" / f"{cve}.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)

    raw = json.dumps(events, sort_keys=True).encode("utf-8")
    artifact.write_bytes(raw)

    manifest = tmp_path / "docs/data/nvd_acquisition_manifest.csv"
    manifest.parent.mkdir(parents=True, exist_ok=True)

    row = {
        "source": "nvd_cvehistory",
        "cve": cve,
        "fetched_at_utc": fetched_at,
        "path": artifact.relative_to(tmp_path).as_posix(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": str(len(raw)),
        "items": str(len(events)),
        "status": "200",
    }

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=row.keys())
        writer.writeheader()
        writer.writerow(row)

    return artifact, manifest


def test_loads_valid_nvd_history_record(tmp_path):
    event = make_event()
    artifact, manifest = write_fixture(tmp_path, [event])

    records = load_nvd_history_records(manifest, tmp_path)

    assert len(records) == 1
    record = records[0]

    assert record.source == "nvd_cvehistory"
    assert record.record_type == "nvd_change_event"
    assert record.entity_id == CVE
    assert record.source_time == datetime(
        2025, 1, 15, 12, 30, 45, 123000, tzinfo=timezone.utc
    )
    assert record.source_time_type == "nvd_change_event_created"
    assert record.source_ref == (
        f"{artifact.relative_to(tmp_path).as_posix()}#{EVENT_ID}"
    )
    assert record.source_url.endswith("/cvehistory/2.0")
    assert record.source_sha256 == hashlib.sha256(
        artifact.read_bytes()
    ).hexdigest()
    assert record.retrieved_at == datetime.fromisoformat(FETCHED_AT)
    assert record.payload == event["change"]


def test_naive_nvd_created_timestamp_is_interpreted_as_utc(tmp_path):
    event = make_event(created="2025-01-15T12:30:45.123")
    _, manifest = write_fixture(tmp_path, [event])

    record = load_nvd_history_records(manifest, tmp_path)[0]

    assert record.source_time.tzinfo == timezone.utc
    assert record.source_time.hour == 12
    assert record.payload["created"] == "2025-01-15T12:30:45.123"


def test_explicit_utc_timestamp_is_supported(tmp_path):
    event = make_event(created="2025-01-15T12:30:45.123Z")
    _, manifest = write_fixture(tmp_path, [event])

    record = load_nvd_history_records(manifest, tmp_path)[0]

    assert record.source_time == datetime(
        2025, 1, 15, 12, 30, 45, 123000, tzinfo=timezone.utc
    )


def test_provenance_rejects_hash_mismatch(tmp_path):
    artifact, manifest = write_fixture(tmp_path, [make_event()])
    artifact.write_bytes(artifact.read_bytes() + b" ")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        get_nvd_history_provenance(artifact, manifest, tmp_path)


def test_provenance_rejects_byte_count_mismatch(tmp_path):
    artifact, manifest = write_fixture(tmp_path, [make_event()])

    raw = artifact.read_bytes()
    artifact.write_bytes(raw + b" ")

    # Update the hash so this test isolates the byte-count check.
    with manifest.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = rows[0].keys()

    rows[0]["sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="Byte-count mismatch"):
        get_nvd_history_provenance(artifact, manifest, tmp_path)


def test_rejects_event_cve_mismatch(tmp_path):
    event = make_event(cve="CVE-2025-99999")
    _, manifest = write_fixture(tmp_path, [event])

    with pytest.raises(ValueError, match="CVE mismatch"):
        load_nvd_history_records(manifest, tmp_path)


def test_rejects_invalid_event_timestamp(tmp_path):
    event = make_event(created="not-a-timestamp")
    _, manifest = write_fixture(tmp_path, [event])

    with pytest.raises(ValueError, match="Invalid created"):
        load_nvd_history_records(manifest, tmp_path)


def test_rejects_non_utc_explicit_event_timestamp(tmp_path):
    event = make_event(created="2025-01-15T12:30:45+02:00")
    _, manifest = write_fixture(tmp_path, [event])

    with pytest.raises(ValueError, match="must represent a UTC timestamp"):
        load_nvd_history_records(manifest, tmp_path)


def test_rejects_duplicate_event_ids_across_artifacts(tmp_path):
    second_cve = "CVE-2025-54321"
    first_event = make_event()
    second_event = make_event(cve=second_cve)

    first_artifact, manifest = write_fixture(
        tmp_path, [first_event]
    )

    second_artifact = (
        tmp_path / "data/raw/nvd_history" / f"{second_cve}.json"
    )
    second_artifact.write_bytes(
        json.dumps([second_event], sort_keys=True).encode("utf-8")
    )

    with manifest.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = rows[0].keys()

    raw = second_artifact.read_bytes()
    rows.append({
        "source": "nvd_cvehistory",
        "cve": second_cve,
        "fetched_at_utc": FETCHED_AT,
        "path": second_artifact.relative_to(tmp_path).as_posix(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": str(len(raw)),
        "items": "1",
        "status": "200",
    })

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="Duplicate NVD change event ID"):
        load_nvd_history_records(manifest, tmp_path)


def test_rejects_duplicate_cve_manifest_entries(tmp_path):
    _, manifest = write_fixture(tmp_path, [make_event()])

    with manifest.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = rows[0].keys()

    rows.append(dict(rows[0]))

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="Duplicate CVE"):
        load_nvd_history_records(manifest, tmp_path)


def test_rejects_manifest_event_count_mismatch(tmp_path):
    artifact, manifest = write_fixture(tmp_path, [make_event()])

    with manifest.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = rows[0].keys()

    rows[0]["items"] = "2"

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with pytest.raises(ValueError, match="Event-count mismatch"):
        get_nvd_history_provenance(artifact, manifest, tmp_path)
