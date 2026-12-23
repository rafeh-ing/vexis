"""NVD CVE Change History evidence adapter."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vexis.ingest.records import EvidenceRecord


ROOT = Path(__file__).resolve().parents[4]
DEFAULT_MANIFEST = ROOT / "docs" / "data" / "nvd_acquisition_manifest.csv"
NVD_HISTORY_URL = (
    "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _parse_utc_timestamp(value: str, field: str) -> datetime:
    """Parse an ISO timestamp and normalize NVD-naive timestamps to UTC."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty timestamp string")

    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid {field}: {value!r}") from exc

    if parsed.tzinfo is None:
        # NVD API timestamps use the UTC/GMT convention.
        parsed = parsed.replace(tzinfo=timezone.utc)

    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError(f"{field} must represent a UTC timestamp")

    return parsed.astimezone(timezone.utc)


def _read_manifest(
    manifest_path: Path,
    root: Path,
) -> list[dict[str, str]]:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"NVD manifest not found: {manifest_path}")

    with manifest_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {
            "source",
            "cve",
            "fetched_at_utc",
            "path",
            "sha256",
            "bytes",
            "items",
            "status",
        }
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("NVD manifest is missing required columns")

        rows = [
            row for row in reader
            if row.get("source") == "nvd_cvehistory"
        ]

    if not rows:
        raise ValueError("No nvd_cvehistory entries found in manifest")

    seen_cves: set[str] = set()
    seen_paths: set[str] = set()

    for row in rows:
        cve = row["cve"]
        relative_path = row["path"]

        if not CVE_PATTERN.fullmatch(cve):
            raise ValueError(f"Invalid CVE in NVD manifest: {cve!r}")

        if cve in seen_cves:
            raise ValueError(f"Duplicate CVE in NVD manifest: {cve}")
        if relative_path in seen_paths:
            raise ValueError(
                f"Duplicate artifact path in NVD manifest: {relative_path}"
            )

        seen_cves.add(cve)
        seen_paths.add(relative_path)

        if row["status"] != "200":
            raise ValueError(
                f"Unexpected HTTP status for {cve}: {row['status']!r}"
            )

        if not SHA256_PATTERN.fullmatch(row["sha256"]):
            raise ValueError(f"Invalid SHA-256 in manifest for {cve}")

        try:
            byte_count = int(row["bytes"])
            item_count = int(row["items"])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid byte/item count for {cve}") from exc

        if byte_count < 0 or item_count < 0:
            raise ValueError(f"Negative byte/item count for {cve}")

        _parse_utc_timestamp(row["fetched_at_utc"], "fetched_at_utc")

        artifact_path = (root / relative_path).resolve()
        try:
            artifact_path.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(
                f"NVD artifact path escapes project root: {relative_path}"
            ) from exc

    return rows


def get_nvd_history_provenance(
    path: str | Path,
    manifest_path: str | Path = DEFAULT_MANIFEST,
    root: str | Path = ROOT,
) -> dict[str, Any]:
    """Return verified acquisition provenance for one NVD history artifact."""
    project_root = Path(root).resolve()
    artifact_path = Path(path).resolve()
    manifest = Path(manifest_path).resolve()

    try:
        relative_path = artifact_path.relative_to(project_root).as_posix()
    except ValueError as exc:
        raise ValueError("NVD artifact must be inside the project root") from exc

    rows = _read_manifest(manifest, project_root)
    matches = [row for row in rows if row["path"] == relative_path]

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one manifest entry for {relative_path}; "
            f"found {len(matches)}"
        )

    row = matches[0]

    if not artifact_path.is_file():
        raise FileNotFoundError(f"NVD artifact not found: {artifact_path}")

    raw = artifact_path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()

    if actual_hash != row["sha256"]:
        raise ValueError(f"SHA-256 mismatch for NVD artifact: {relative_path}")

    if len(raw) != int(row["bytes"]):
        raise ValueError(f"Byte-count mismatch for NVD artifact: {relative_path}")

    try:
        events = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in NVD artifact: {relative_path}") from exc

    if not isinstance(events, list):
        raise ValueError(f"NVD history root must be a list: {relative_path}")

    if len(events) != int(row["items"]):
        raise ValueError(f"Event-count mismatch for NVD artifact: {relative_path}")

    retrieved_at = _parse_utc_timestamp(
        row["fetched_at_utc"], "fetched_at_utc"
    )

    return {
        "cve": row["cve"],
        "path": relative_path,
        "source_url": NVD_HISTORY_URL,
        "source_sha256": actual_hash,
        "retrieved_at": retrieved_at,
        "events": events,
    }


def _validate_change_event(
    item: Any,
    expected_cve: str,
    path: str,
) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError(f"Invalid event object in {path}")

    change = item.get("change")
    if not isinstance(change, dict):
        raise ValueError(f"Missing or invalid 'change' object in {path}")

    event_id = change.get("cveChangeId")
    if not isinstance(event_id, str):
        raise ValueError(f"Missing cveChangeId in {path}")

    try:
        uuid.UUID(event_id)
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid cveChangeId {event_id!r} in {path}") from exc

    cve = change.get("cveId")
    if cve != expected_cve or not isinstance(cve, str):
        raise ValueError(
            f"CVE mismatch in {path}: expected {expected_cve}, got {cve!r}"
        )

    if not CVE_PATTERN.fullmatch(cve):
        raise ValueError(f"Invalid cveId {cve!r} in {path}")

    _parse_utc_timestamp(change.get("created"), "created")

    for field in ("eventName", "sourceIdentifier"):
        value = change.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Missing or invalid {field} in {path}")

    details = change.get("details")
    if not isinstance(details, list):
        raise ValueError(f"Missing or invalid details list in {path}")

    if not all(isinstance(detail, dict) for detail in details):
        raise ValueError(f"Invalid detail entry in {path}")

    return change


def load_nvd_history_records(
    manifest_path: str | Path = DEFAULT_MANIFEST,
    root: str | Path = ROOT,
) -> list[EvidenceRecord]:
    """Load all verified NVD change-history events as EvidenceRecords."""
    project_root = Path(root).resolve()
    manifest = Path(manifest_path).resolve()
    rows = _read_manifest(manifest, project_root)

    records: list[EvidenceRecord] = []
    seen_event_ids: set[str] = set()

    for row in rows:
        artifact_path = (project_root / row["path"]).resolve()
        provenance = get_nvd_history_provenance(
            artifact_path,
            manifest_path=manifest,
            root=project_root,
        )

        for item in provenance["events"]:
            change = _validate_change_event(
                item,
                expected_cve=row["cve"],
                path=provenance["path"],
            )

            event_id = change["cveChangeId"]
            if event_id in seen_event_ids:
                raise ValueError(f"Duplicate NVD change event ID: {event_id}")
            seen_event_ids.add(event_id)

            source_time = _parse_utc_timestamp(change["created"], "created")

            records.append(
                EvidenceRecord(
                    source="nvd_cvehistory",
                    record_type="nvd_change_event",
                    entity_id=change["cveId"],
                    source_time=source_time,
                    source_time_type="nvd_change_event_created",
                    source_ref=f"{provenance['path']}#{event_id}",
                    source_url=provenance["source_url"],
                    source_sha256=provenance["source_sha256"],
                    payload=dict(change),
                    retrieved_at=provenance["retrieved_at"],
                )
            )

    return records
