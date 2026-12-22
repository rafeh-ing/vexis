from datetime import datetime, timezone

import pytest

from vexis.ingest.records import EvidenceRecord


def valid_record(**overrides):
    values = {
        "source": "epss",
        "record_type": "epss_score",
        "entity_id": "CVE-2025-1234",
        "source_time": datetime(2025, 3, 17, tzinfo=timezone.utc),
        "source_time_type": "score_generation_time",
        "source_ref": "data/raw/epss/example.csv.gz",
        "payload": {"epss": 0.5},
    }
    values.update(overrides)
    return EvidenceRecord(**values)


def test_valid_record():
    record = valid_record()
    assert record.source == "epss"
    assert record.entity_id == "CVE-2025-1234"


def test_source_time_must_be_timezone_aware():
    with pytest.raises(ValueError, match="timezone-aware"):
        valid_record(source_time=datetime(2025, 3, 17))


def test_retrieval_time_must_be_timezone_aware():
    with pytest.raises(ValueError, match="timezone-aware"):
        valid_record(retrieved_at=datetime(2025, 3, 17))


def test_source_time_can_be_unknown():
    assert valid_record(source_time=None).source_time is None


def test_required_identity_cannot_be_empty():
    with pytest.raises(ValueError, match="entity_id"):
        valid_record(entity_id="")


def test_payload_must_be_mapping():
    with pytest.raises(TypeError, match="mapping"):
        valid_record(payload="invalid")


def test_invalid_sha256_rejected():
    with pytest.raises(ValueError, match="SHA-256"):
        valid_record(source_sha256="not-a-hash")


def test_valid_sha256_accepted():
    digest = "a" * 64
    assert valid_record(source_sha256=digest).source_sha256 == digest
