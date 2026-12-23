import csv
import hashlib
import json
from pathlib import Path

import pytest

from vexis.ingest.adapters.cvelist_commits import (
    get_cvelist_commits_provenance,
    load_cvelist_commit_records,
)


FIELDS = [
    "source",
    "cve",
    "fetched_at_utc",
    "path",
    "sha256",
    "bytes",
    "items",
    "status",
]

FETCHED_AT = "2026-12-07T22:08:17.807142+00:00"
COMMIT_DATE = "2026-02-24T19:44:11Z"
COMMIT_SHA = "a48b1385b7960ed296173e5f35efe8c85aa00d45"


def write_fixture(root, artifacts):
    """Write artifacts and their acquisition manifest."""
    manifest_path = root / "manifest.csv"
    rows = []

    for cve, commits in artifacts.items():
        relative_path = (
            f"data/raw/cvelist_history/{cve}_commits.json"
        )
        artifact_path = root / relative_path
        artifact_path.parent.mkdir(parents=True, exist_ok=True)

        raw = json.dumps(
            commits,
            sort_keys=True,
        ).encode("utf-8")

        artifact_path.write_bytes(raw)

        rows.append({
            "source": "cvelist_commits",
            "cve": cve,
            "fetched_at_utc": FETCHED_AT,
            "path": relative_path,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": str(len(raw)),
            "items": str(len(commits)),
            "status": "200",
        })

    with manifest_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    return manifest_path


def valid_commit(sha=COMMIT_SHA, date=COMMIT_DATE):
    return {"sha": sha, "date": date}


def test_load_valid_commit_record(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit()]},
    )

    records = load_cvelist_commit_records(
        manifest_path=manifest,
        root=tmp_path,
    )

    assert len(records) == 1

    record = records[0]
    assert record.source == "cvelist_commits"
    assert record.record_type == "cvelist_commit"
    assert record.entity_id == "CVE-2022-22587"
    assert record.source_time.isoformat() == (
        "2026-02-24T19:44:11+00:00"
    )
    assert record.source_time_type == (
        "github_commit_committer_date"
    )
    assert record.source_ref.endswith(f"#{COMMIT_SHA}")
    assert record.source_url.endswith("/commits")
    assert record.source_sha256 is not None
    assert record.retrieved_at.isoformat() == FETCHED_AT
    assert record.payload == valid_commit()


def test_shared_commit_across_different_cves_is_preserved(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {
            "CVE-2022-22587": [valid_commit()],
            "CVE-2022-22588": [valid_commit()],
        },
    )

    records = load_cvelist_commit_records(
        manifest_path=manifest,
        root=tmp_path,
    )

    assert len(records) == 2
    assert {record.entity_id for record in records} == {
        "CVE-2022-22587",
        "CVE-2022-22588",
    }
    assert len({record.source_ref for record in records}) == 2


def test_duplicate_commit_within_same_cve_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {
            "CVE-2022-22587": [
                valid_commit(),
                valid_commit(),
            ],
        },
    )

    with pytest.raises(ValueError, match="Duplicate CVE-to-commit"):
        load_cvelist_commit_records(
            manifest_path=manifest,
            root=tmp_path,
        )


def test_inconsistent_date_for_shared_commit_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {
            "CVE-2022-22587": [
                valid_commit(date=COMMIT_DATE),
            ],
            "CVE-2022-22588": [
                valid_commit(date="2026-02-25T19:44:11Z"),
            ],
        },
    )

    with pytest.raises(ValueError, match="Inconsistent committer dates"):
        load_cvelist_commit_records(
            manifest_path=manifest,
            root=tmp_path,
        )


@pytest.mark.parametrize(
    "sha",
    [
        "not-a-sha",
        "a" * 39,
        "A" * 40,
        "g" * 40,
    ],
)
def test_invalid_commit_sha_is_rejected(tmp_path, sha):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit(sha=sha)]},
    )

    with pytest.raises(ValueError, match="Invalid commit SHA"):
        load_cvelist_commit_records(
            manifest_path=manifest,
            root=tmp_path,
        )


@pytest.mark.parametrize(
    "date",
    [
        "2026-02-24T19:44:11",
        "not-a-date",
        "2026-02-24T19:44:11+01:00",
    ],
)
def test_invalid_commit_date_is_rejected(tmp_path, date):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit(date=date)]},
    )

    with pytest.raises(ValueError):
        load_cvelist_commit_records(
            manifest_path=manifest,
            root=tmp_path,
        )


def test_unexpected_commit_fields_are_rejected(tmp_path):
    commit = {
        **valid_commit(),
        "author": "unexpected",
    }

    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [commit]},
    )

    with pytest.raises(ValueError, match="Unexpected commit fields"):
        load_cvelist_commit_records(
            manifest_path=manifest,
            root=tmp_path,
        )


def test_artifact_hash_mismatch_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit()]},
    )

    artifact = (
        tmp_path
        / "data/raw/cvelist_history/CVE-2022-22587_commits.json"
    )
    artifact.write_text("[]", encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        get_cvelist_commits_provenance(
            artifact,
            manifest_path=manifest,
            root=tmp_path,
        )


def test_artifact_byte_count_mismatch_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit()]},
    )

    rows = list(csv.DictReader(manifest.open(encoding="utf-8")))
    rows[0]["bytes"] = str(int(rows[0]["bytes"]) + 1)

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    artifact = (
        tmp_path
        / "data/raw/cvelist_history/CVE-2022-22587_commits.json"
    )

    with pytest.raises(ValueError, match="Byte-count mismatch"):
        get_cvelist_commits_provenance(
            artifact,
            manifest_path=manifest,
            root=tmp_path,
        )


def test_artifact_item_count_mismatch_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit()]},
    )

    rows = list(csv.DictReader(manifest.open(encoding="utf-8")))
    rows[0]["items"] = "2"

    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    artifact = (
        tmp_path
        / "data/raw/cvelist_history/CVE-2022-22587_commits.json"
    )

    with pytest.raises(ValueError, match="Commit-count mismatch"):
        get_cvelist_commits_provenance(
            artifact,
            manifest_path=manifest,
            root=tmp_path,
        )


def test_artifact_outside_project_root_is_rejected(tmp_path):
    manifest = write_fixture(
        tmp_path,
        {"CVE-2022-22587": [valid_commit()]},
    )

    outside = tmp_path.parent / "outside.json"
    outside.write_text("[]", encoding="utf-8")

    with pytest.raises(ValueError, match="inside the project root"):
        get_cvelist_commits_provenance(
            outside,
            manifest_path=manifest,
            root=tmp_path,
        )
