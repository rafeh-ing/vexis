from datetime import datetime, timezone

import pytest

from vexis.ingest.engine import (
    AdapterExecution,
    IngestionResult,
    run_ingestion,
)
from vexis.ingest.records import EvidenceRecord
from vexis.ingest import engine


def make_record(source):
    return EvidenceRecord(
        source=source,
        record_type="test_record",
        entity_id="CVE-2025-1234",
        source_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        source_time_type="test_timestamp",
        source_ref=f"test/{source}",
        payload={"value": 1},
    )


def test_successful_adapter_execution(monkeypatch):
    monkeypatch.setattr(
        engine,
        "get_adapter",
        lambda source: lambda: [make_record(source)],
    )

    result = run_ingestion(["epss"])

    assert len(result.records) == 1
    assert result.records[0].source == "epss"
    assert result.successful_sources == ("epss",)
    assert result.failed_sources == ()
    assert result.is_successful


def test_multiple_sources_are_aggregated(monkeypatch):
    monkeypatch.setattr(
        engine,
        "get_adapter",
        lambda source: lambda: [
            make_record(source),
            make_record(source),
        ],
    )

    result = run_ingestion(["epss", "cisa_kev"])

    assert len(result.records) == 4
    assert result.successful_sources == ("epss", "cisa_kev")
    assert [run.record_count for run in result.executions] == [2, 2]


def test_one_adapter_failure_does_not_stop_other_sources(monkeypatch):
    def fake_get_adapter(source):
        def adapter():
            if source == "epss":
                raise RuntimeError("Simulated adapter failure")
            return [make_record(source)]

        return adapter

    monkeypatch.setattr(engine, "get_adapter", fake_get_adapter)

    result = run_ingestion(["epss", "cisa_kev"])

    assert len(result.records) == 1
    assert result.records[0].source == "cisa_kev"

    assert result.failed_sources == ("epss",)
    assert result.successful_sources == ("cisa_kev",)

    assert result.executions[0].error_type == "RuntimeError"
    assert result.executions[1].success is True
    assert result.executions[1].record_count == 1
def test_invalid_adapter_return_type_is_reported(monkeypatch):
    monkeypatch.setattr(
        engine,
        "get_adapter",
        lambda source: lambda: "invalid",
    )

    result = run_ingestion(["epss"])

    assert result.failed_sources == ("epss",)
    assert result.records == ()
    assert result.executions[0].error_type == "TypeError"


def test_mismatched_record_source_is_rejected(monkeypatch):
    monkeypatch.setattr(
        engine,
        "get_adapter",
        lambda source: lambda: [make_record("cisa_kev")],
    )

    result = run_ingestion(["epss"])

    assert result.failed_sources == ("epss",)
    assert result.records == ()


def test_adapter_keyword_arguments_are_forwarded(monkeypatch):
    received = {}

    def fake_adapter(day):
        received["day"] = day
        return [make_record("epss")]

    monkeypatch.setattr(
        engine,
        "get_adapter",
        lambda source: fake_adapter,
    )

    run_ingestion(
        ["epss"],
        adapter_kwargs={"epss": {"day": "2025-03-17"}},
    )

    assert received["day"] == "2025-03-17"


def test_empty_source_selection_is_rejected():
    with pytest.raises(ValueError, match="At least one source"):
        run_ingestion([])


def test_duplicate_sources_are_rejected():
    with pytest.raises(ValueError, match="Duplicate"):
        run_ingestion(["epss", "epss"])


def test_unknown_source_is_rejected():
    with pytest.raises(ValueError, match="Unknown sources"):
        run_ingestion(["unknown"])


def test_configuration_for_unselected_source_is_rejected():
    with pytest.raises(ValueError, match="unselected sources"):
        run_ingestion(
            ["epss"],
            adapter_kwargs={"cisa_kev": {}},
        )


def test_invalid_adapter_configuration_is_rejected():
    with pytest.raises(TypeError, match="must be a mapping"):
        run_ingestion(
            ["epss"],
            adapter_kwargs={"epss": "invalid"},
        )


def test_execution_result_structure():
    execution = AdapterExecution(
        source="epss",
        success=True,
        record_count=10,
    )

    result = IngestionResult(
        records=(),
        executions=(execution,),
    )

    assert result.is_successful
    assert not result.has_failures
    assert result.successful_sources == ("epss",)
    assert result.failed_sources == ()
