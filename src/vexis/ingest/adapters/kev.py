"""Convert the CISA KEV catalogue into VEXIS evidence records."""

import datetime as dt
import hashlib
import json
import re
import subprocess
from pathlib import Path

from vexis.config import ROOT, RAW
from vexis.ingest.records import EvidenceRecord


KEV_REPO = RAW / "kev" / "kev-data"
KEV_PATH = KEV_REPO / "known_exploited_vulnerabilities.json"

SOURCE_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
CWE_PATTERN = re.compile(r"^CWE-[0-9]+$")

REQUIRED_FIELDS = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
)


def _parse_date(value, field_name):
    """Parse a strict YYYY-MM-DD source date."""
    if not isinstance(value, str):
        raise ValueError(f"KEV {field_name} must be a string")

    try:
        parsed = dt.date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"Invalid KEV {field_name}: {value!r}") from exc

    if parsed.isoformat() != value:
        raise ValueError(f"Invalid KEV {field_name}: {value!r}")

    return parsed


def _parse_release_timestamp(value):
    """Parse CISA's timezone-aware catalog release timestamp."""
    if not isinstance(value, str):
        raise ValueError("KEV dateReleased must be a string")

    try:
        timestamp = dt.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError("Invalid KEV dateReleased") from exc

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("KEV dateReleased must be timezone-aware")

    return timestamp


def _validate_entry(entry, index):
    """Validate fields required to create one KEV evidence record."""
    if not isinstance(entry, dict):
        raise ValueError(
            f"KEV vulnerability at index {index} is not an object"
        )

    for field in REQUIRED_FIELDS:
        value = entry.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"KEV entry {index}: required field {field!r} "
                "is missing or invalid"
            )

    cve_id = entry["cveID"]

    if not CVE_PATTERN.fullmatch(cve_id):
        raise ValueError(
            f"KEV entry {index}: invalid CVE identifier {cve_id!r}"
        )

    _parse_date(entry["dateAdded"], "dateAdded")
    _parse_date(entry["dueDate"], "dueDate")

    if "knownRansomwareCampaignUse" in entry:
        value = entry["knownRansomwareCampaignUse"]
        if value not in ("Known", "Unknown"):
            raise ValueError(
                f"KEV entry {index}: invalid knownRansomwareCampaignUse"
            )

    if "forensicTriage" in entry:
        value = entry["forensicTriage"]
        if value not in ("Yes", "No"):
            raise ValueError(
                f"KEV entry {index}: invalid forensicTriage"
            )

    if "notes" in entry and not isinstance(entry["notes"], str):
        raise ValueError(f"KEV entry {index}: notes must be a string")

    if "cwes" in entry:
        cwes = entry["cwes"]

        if not isinstance(cwes, list):
            raise ValueError(f"KEV entry {index}: cwes must be a list")

        if any(
            not isinstance(cwe, str) or not CWE_PATTERN.fullmatch(cwe)
            for cwe in cwes
        ):
            raise ValueError(f"KEV entry {index}: invalid CWE identifier")

    return cve_id


def get_kev_provenance(path=None):
    """Verify the local KEV artifact and identify its Git snapshot.

    The Git revision identifies the local repository snapshot. It is not
    interpreted as CISA's publication time or the file's retrieval time.
    """
    if path is None:
        path = KEV_PATH

    target = Path(path).resolve()
    repo = Path(KEV_REPO).resolve()

    try:
        relative_to_repo = target.relative_to(repo)
        relative_to_root = target.relative_to(Path(ROOT).resolve())
    except ValueError as exc:
        raise ValueError(
            "KEV file must be inside the configured repository and project"
        ) from exc

    if not target.is_file():
        raise FileNotFoundError(f"KEV catalogue not found: {target}")

    tracked = subprocess.run(
        [
            "git", "-C", str(repo),
            "ls-files", "--error-unmatch",
            relative_to_repo.as_posix(),
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    if tracked.returncode != 0:
        raise ValueError("KEV catalogue is not tracked by Git")

    status = subprocess.run(
        [
            "git", "-C", str(repo),
            "status", "--porcelain",
            "--", relative_to_repo.as_posix(),
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    if status.stdout.strip():
        raise ValueError(
            "KEV catalogue has uncommitted changes; "
            "commit or restore it before ingestion"
        )

    revision = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Could not determine a valid KEV Git revision")

    digest = hashlib.sha256()

    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    return {
        "source_url": SOURCE_URL,
        "source_sha256": digest.hexdigest(),
        "source_ref": (
            f"{relative_to_root.as_posix()}@{revision}"
        ),
        "git_revision": revision,
    }


def load_kev_records(path=None):
    """Load a KEV catalogue snapshot into one record per CVE."""
    if path is None:
        path = KEV_PATH

    path = Path(path).resolve()
    provenance = get_kev_provenance(path)

    try:
        with path.open(encoding="utf-8") as stream:
            catalog = json.load(stream)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("Invalid KEV JSON catalogue") from exc

    if not isinstance(catalog, dict):
        raise ValueError("KEV catalogue root must be a JSON object")

    for field in (
        "catalogVersion",
        "dateReleased",
        "count",
        "vulnerabilities",
    ):
        if field not in catalog:
            raise ValueError(f"KEV catalogue is missing {field!r}")

    catalog_version = catalog["catalogVersion"]

    if not isinstance(catalog_version, str) or not catalog_version.strip():
        raise ValueError("KEV catalogVersion must be a non-empty string")

    _parse_release_timestamp(catalog["dateReleased"])

    vulnerabilities = catalog["vulnerabilities"]

    if not isinstance(vulnerabilities, list):
        raise ValueError("KEV vulnerabilities must be a list")

    if type(catalog["count"]) is not int or catalog["count"] < 0:
        raise ValueError("KEV count must be a non-negative integer")

    if catalog["count"] != len(vulnerabilities):
        raise ValueError(
            "KEV catalog count does not match vulnerabilities length"
        )

    records = []
    seen_cves = set()

    for index, entry in enumerate(vulnerabilities):
        cve_id = _validate_entry(entry, index)

        if cve_id in seen_cves:
            raise ValueError(f"Duplicate CVE in KEV catalogue: {cve_id}")

        seen_cves.add(cve_id)

        date_added = _parse_date(entry["dateAdded"], "dateAdded")

        # dateAdded has day-level precision. UTC midnight is its
        # representation in EvidenceRecord, not an exact addition time.
        source_time = dt.datetime.combine(
            date_added,
            dt.time.min,
            tzinfo=dt.timezone.utc,
        )

        payload = {
            **entry,
            "catalogVersion": catalog_version,
            "dateReleased": catalog["dateReleased"],
        }

        records.append(
            EvidenceRecord(
                source="cisa_kev",
                record_type="kev_catalog_entry",
                entity_id=cve_id,
                source_time=source_time,
                source_time_type="catalog_date_added",
                source_ref=provenance["source_ref"],
                source_url=provenance["source_url"],
                source_sha256=provenance["source_sha256"],
                retrieved_at=None,
                payload=payload,
            )
        )

    return records
