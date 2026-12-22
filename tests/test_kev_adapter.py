import datetime as dt
import hashlib
import json
import subprocess

import pytest

from vexis.ingest.adapters import kev


def sample_entry(cve="CVE-2025-1234"):
    return {
        "cveID": cve,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example Vulnerability",
        "dateAdded": "2025-03-17",
        "shortDescription": "Example description",
        "requiredAction": "Apply the vendor mitigation.",
        "dueDate": "2025-04-01",
        "knownRansomwareCampaignUse": "Unknown",
        "forensicTriage": "Yes",
        "notes": "Example note",
        "cwes": ["CWE-79"],
    }


def create_catalog(path, entries=None):
    entries = entries if entries is not None else [sample_entry()]

    catalog = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2025.03.17",
        "dateReleased": "2025-03-17T12:00:00Z",
        "count": len(entries),
        "vulnerabilities": entries,
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(catalog), encoding="utf-8")

    return catalog


def initialize_git_repo(repo, file_path):
    subprocess.run(["git", "-C", str(repo), "init"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "add", file_path.name],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "Add KEV catalogue"],
        check=True,
    )


def commit_catalog_change(path):
    subprocess.run(
        ["git", "-C", str(path.parent), "add", path.name],
        check=True,
    )
    subprocess.run(
        [
            "git", "-C", str(path.parent),
            "commit", "-m", "Update test catalogue",
        ],
        check=True,
    )


def setup_kev(tmp_path, monkeypatch, entries=None):
    root = tmp_path
    repo = root / "data" / "raw" / "kev" / "kev-data"
    path = repo / "known_exploited_vulnerabilities.json"

    create_catalog(path, entries)
    initialize_git_repo(repo, path)

    monkeypatch.setattr(kev, "ROOT", root)
    monkeypatch.setattr(kev, "KEV_REPO", repo)
    monkeypatch.setattr(kev, "KEV_PATH", path)

    return path


def test_load_kev_records(tmp_path, monkeypatch):
    path = setup_kev(tmp_path, monkeypatch)

    records = kev.load_kev_records()

    assert len(records) == 1

    record = records[0]

    assert record.source == "cisa_kev"
    assert record.record_type == "kev_catalog_entry"
    assert record.entity_id == "CVE-2025-1234"

    assert record.source_time == dt.datetime(
        2025, 3, 17, tzinfo=dt.timezone.utc
    )
    assert record.source_time_type == "catalog_date_added"

    assert record.source_url == kev.SOURCE_URL
    assert record.source_sha256 == hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    assert record.retrieved_at is None

    revision = subprocess.run(
        ["git", "-C", str(path.parent), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    assert record.source_ref.endswith("@" + revision)

    assert record.payload["vendorProject"] == "Example Vendor"
    assert record.payload["product"] == "Example Product"
    assert record.payload["cwes"] == ["CWE-79"]
    assert record.payload["catalogVersion"] == "2025.03.17"
    assert record.payload["dateReleased"] == "2025-03-17T12:00:00Z"


def test_optional_fields_can_be_absent(tmp_path, monkeypatch):
    entry = sample_entry()

    for field in (
        "knownRansomwareCampaignUse",
        "forensicTriage",
        "notes",
        "cwes",
    ):
        entry.pop(field)

    setup_kev(tmp_path, monkeypatch, [entry])

    records = kev.load_kev_records()

    assert len(records) == 1
    assert "cwes" not in records[0].payload


def test_duplicate_cve_rejected(tmp_path, monkeypatch):
    entry = sample_entry()
    setup_kev(tmp_path, monkeypatch, [entry, entry])

    with pytest.raises(ValueError, match="Duplicate CVE"):
        kev.load_kev_records()


def test_catalog_count_mismatch_rejected(tmp_path, monkeypatch):
    path = setup_kev(tmp_path, monkeypatch)

    catalog = json.loads(path.read_text())
    catalog["count"] = 99
    path.write_text(json.dumps(catalog))
    commit_catalog_change(path)

    with pytest.raises(ValueError, match="count does not match"):
        kev.load_kev_records()


def test_invalid_cve_rejected(tmp_path, monkeypatch):
    entry = sample_entry(cve="not-a-cve")
    setup_kev(tmp_path, monkeypatch, [entry])

    with pytest.raises(ValueError, match="invalid CVE"):
        kev.load_kev_records()


def test_invalid_date_added_rejected(tmp_path, monkeypatch):
    entry = sample_entry()
    entry["dateAdded"] = "17-03-2025"
    setup_kev(tmp_path, monkeypatch, [entry])

    with pytest.raises(ValueError, match="dateAdded"):
        kev.load_kev_records()


def test_invalid_cwe_rejected(tmp_path, monkeypatch):
    entry = sample_entry()
    entry["cwes"] = ["not-a-cwe"]
    setup_kev(tmp_path, monkeypatch, [entry])

    with pytest.raises(ValueError, match="CWE"):
        kev.load_kev_records()


def test_uncommitted_catalog_rejected(tmp_path, monkeypatch):
    path = setup_kev(tmp_path, monkeypatch)

    path.write_text(path.read_text() + "\n")

    with pytest.raises(ValueError, match="uncommitted changes"):
        kev.load_kev_records()


def test_hash_is_computed_from_artifact(tmp_path, monkeypatch):
    path = setup_kev(tmp_path, monkeypatch)

    provenance = kev.get_kev_provenance(path)

    expected = hashlib.sha256(path.read_bytes()).hexdigest()

    assert provenance["source_sha256"] == expected


def test_naive_release_timestamp_rejected(tmp_path, monkeypatch):
    path = setup_kev(tmp_path, monkeypatch)

    catalog = json.loads(path.read_text())
    catalog["dateReleased"] = "2025-03-17T12:00:00"
    path.write_text(json.dumps(catalog))
    commit_catalog_change(path)

    with pytest.raises(ValueError, match="timezone-aware"):
        kev.load_kev_records()
