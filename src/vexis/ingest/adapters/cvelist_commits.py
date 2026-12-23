"""CVE List V5 Git commit-history evidence adapter."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vexis.ingest.records import EvidenceRecord


ROOT = Path(__file__).resolve().parents[4]
DEFAULT_MANIFEST = (
    ROOT / "docs" / "data" / "l0_03_manifest_2026-12-07.csv"
)

GITHUB_COMMITS_URL = (
    "https://api.github.com/repos/CVEProject/cvelistV5/commits"
)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _parse_utc_timestamp(value: str, field: str) -> datetime:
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
        raise ValueError(f"{field} must include a timezone")

    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError(f"{field} must represent a UTC timestamp")

    return parsed.astimezone(timezone.utc)


def _read_manifest(
    manifest_path: Path,
    root: Path,
) -> list[dict[str, str]]:
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"CVE List manifest not found: {manifest_path}"
        )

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

    with manifest_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)

        if not reader.fieldnames or not required.issubset(
            reader.fieldnames
        ):
            raise ValueError(
                "CVE List manifest is missing required columns"
            )

        rows = [
            row for row in reader
            if row.get("source") == "cvelist_commits"
        ]

    if not rows:
        raise ValueError(
            "No cvelist_commits entries found in manifest"
        )

    seen_cves: set[str] = set()
    seen_paths: set[str] = set()

    for row in rows:
        cve = row["cve"]
        relative_path = row["path"]

        if not CVE_PATTERN.fullmatch(cve):
            raise ValueError(
                f"Invalid CVE in CVE List manifest: {cve!r}"
            )

        if cve in seen_cves:
            raise ValueError(
                f"Duplicate CVE in CVE List manifest: {cve}"
            )

        if relative_path in seen_paths:
            raise ValueError(
                f"Duplicate artifact path: {relative_path}"
            )

        seen_cves.add(cve)
        seen_paths.add(relative_path)

        if row["status"] != "200":
            raise ValueError(
                f"Unexpected HTTP status for {cve}: {row['status']!r}"
            )

        if not SHA256_PATTERN.fullmatch(row["sha256"]):
            raise ValueError(
                f"Invalid SHA-256 in manifest for {cve}"
            )

        try:
            byte_count = int(row["bytes"])
            item_count = int(row["items"])
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid byte/item count for {cve}"
            ) from exc

        if byte_count < 0 or item_count < 0:
            raise ValueError(
                f"Negative byte/item count for {cve}"
            )

        _parse_utc_timestamp(
            row["fetched_at_utc"],
            "fetched_at_utc",
        )

        artifact_path = (root / relative_path).resolve()

        try:
            artifact_path.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(
                f"Artifact path escapes project root: {relative_path}"
            ) from exc

    return rows


def get_cvelist_commits_provenance(
    path: str | Path,
    manifest_path: str | Path = DEFAULT_MANIFEST,
    root: str | Path = ROOT,
) -> dict[str, Any]:
    """Return verified acquisition provenance for one commit artifact."""
    project_root = Path(root).resolve()
    artifact_path = Path(path).resolve()
    manifest = Path(manifest_path).resolve()

    try:
        relative_path = artifact_path.relative_to(
            project_root
        ).as_posix()
    except ValueError as exc:
        raise ValueError(
            "CVE List artifact must be inside the project root"
        ) from exc

    rows = _read_manifest(manifest, project_root)

    matches = [
        row for row in rows
        if row["path"] == relative_path
    ]

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one manifest entry for "
            f"{relative_path}; found {len(matches)}"
        )

    row = matches[0]

    if not artifact_path.is_file():
        raise FileNotFoundError(
            f"CVE List artifact not found: {artifact_path}"
        )

    raw = artifact_path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()

    if actual_hash != row["sha256"]:
        raise ValueError(
            f"SHA-256 mismatch for CVE List artifact: {relative_path}"
        )

    if len(raw) != int(row["bytes"]):
        raise ValueError(
            f"Byte-count mismatch for CVE List artifact: {relative_path}"
        )

    try:
        commits = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Invalid JSON in CVE List artifact: {relative_path}"
        ) from exc

    if not isinstance(commits, list):
        raise ValueError(
            f"CVE List history root must be a list: {relative_path}"
        )

    if len(commits) != int(row["items"]):
        raise ValueError(
            f"Commit-count mismatch for CVE List artifact: {relative_path}"
        )

    return {
        "cve": row["cve"],
        "path": relative_path,
        "source_url": GITHUB_COMMITS_URL,
        "source_sha256": actual_hash,
        "retrieved_at": _parse_utc_timestamp(
            row["fetched_at_utc"],
            "fetched_at_utc",
        ),
        "commits": commits,
    }


def _validate_commit(
    commit: Any,
    path: str,
) -> dict[str, str]:
    if not isinstance(commit, dict):
        raise ValueError(f"Invalid commit object in {path}")

    sha = commit.get("sha")
    if not isinstance(sha, str) or not SHA_PATTERN.fullmatch(sha):
        raise ValueError(f"Invalid commit SHA in {path}: {sha!r}")

    date = commit.get("date")
    if not isinstance(date, str):
        raise ValueError(f"Missing commit date in {path}")

    _parse_utc_timestamp(date, "commit date")

    # The acquisition process intentionally retains only these
    # two fields from each GitHub API response.
    if set(commit) != {"sha", "date"}:
        raise ValueError(
            f"Unexpected commit fields in {path}: {sorted(commit)}"
        )

    return commit


def load_cvelist_commit_records(
    manifest_path: str | Path = DEFAULT_MANIFEST,
    root: str | Path = ROOT,
) -> list[EvidenceRecord]:
    """Load verified CVE-to-commit relationships as evidence records."""
    project_root = Path(root).resolve()
    manifest = Path(manifest_path).resolve()

    rows = _read_manifest(manifest, project_root)

    records: list[EvidenceRecord] = []
    seen_relationships: set[tuple[str, str]] = set()
    sha_dates: dict[str, datetime] = {}

    for row in rows:
        artifact_path = (
            project_root / row["path"]
        ).resolve()

        provenance = get_cvelist_commits_provenance(
            artifact_path,
            manifest_path=manifest,
            root=project_root,
        )

        for item in provenance["commits"]:
            commit = _validate_commit(
                item,
                provenance["path"],
            )

            sha = commit["sha"]
            source_time = _parse_utc_timestamp(
                commit["date"],
                "commit date",
            )

            relationship = (row["cve"], sha)

            if relationship in seen_relationships:
                raise ValueError(
                    f"Duplicate CVE-to-commit relationship: "
                    f"{row['cve']}#{sha}"
                )

            seen_relationships.add(relationship)

            previous_date = sha_dates.get(sha)

            if previous_date is not None and previous_date != source_time:
                raise ValueError(
                    f"Inconsistent committer dates for commit {sha}"
                )

            sha_dates[sha] = source_time

            records.append(
                EvidenceRecord(
                    source="cvelist_commits",
                    record_type="cvelist_commit",
                    entity_id=row["cve"],
                    source_time=source_time,
                    source_time_type=(
                        "github_commit_committer_date"
                    ),
                    source_ref=f"{provenance['path']}#{sha}",
                    source_url=provenance["source_url"],
                    source_sha256=provenance["source_sha256"],
                    payload=dict(commit),
                    retrieved_at=provenance["retrieved_at"],
                )
            )

    return records
