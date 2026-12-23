
"""Unified orchestration for VEXIS evidence ingestion."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from vexis.ingest.records import EvidenceRecord
from vexis.ingest.registry import get_adapter, list_adapters


@dataclass(frozen=True)
class AdapterExecution:
    """Outcome of executing one evidence adapter."""

    source: str
    success: bool
    record_count: int
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True)
class IngestionResult:
    """Aggregated evidence and execution outcomes."""

    records: tuple[EvidenceRecord, ...]
    executions: tuple[AdapterExecution, ...]

    @property
    def successful_sources(self) -> tuple[str, ...]:
        return tuple(
            execution.source
            for execution in self.executions
            if execution.success
        )

    @property
    def failed_sources(self) -> tuple[str, ...]:
        return tuple(
            execution.source
            for execution in self.executions
            if not execution.success
        )

    @property
    def is_successful(self) -> bool:
        return not self.failed_sources

    @property
    def has_failures(self) -> bool:
        return bool(self.failed_sources)


def run_ingestion(
    sources: Sequence[str],
    adapter_kwargs: Mapping[str, Mapping[str, Any]] | None = None,
) -> IngestionResult:
    """Execute selected adapters and aggregate their evidence records.

    Adapter failures are captured independently. Successful adapters
    retain their records even when another adapter fails.

    Args:
        sources: Ordered source identifiers to execute.
        adapter_kwargs: Optional keyword arguments for each source.

    Returns:
        IngestionResult containing aggregated records and execution
        outcomes.

    Raises:
        TypeError: If source selection or configuration has an invalid type.
        ValueError: If source selection or configuration is invalid.
    """
    if isinstance(sources, str) or not isinstance(sources, Sequence):
        raise TypeError("sources must be a sequence of source identifiers")

    selected_sources = tuple(sources)

    if not selected_sources:
        raise ValueError("At least one source must be selected")

    if any(
        not isinstance(source, str) or not source.strip()
        for source in selected_sources
    ):
        raise ValueError("Source identifiers must be non-empty strings")

    if len(selected_sources) != len(set(selected_sources)):
        raise ValueError("Duplicate source identifiers are not allowed")

    available_sources = set(list_adapters())
    unknown_sources = set(selected_sources) - available_sources

    if unknown_sources:
        raise ValueError(
            f"Unknown sources: {', '.join(sorted(unknown_sources))}"
        )

    if adapter_kwargs is None:
        adapter_kwargs = {}

    if not isinstance(adapter_kwargs, Mapping):
        raise TypeError("adapter_kwargs must be a mapping")

    unexpected_config = set(adapter_kwargs) - set(selected_sources)

    if unexpected_config:
        raise ValueError(
            "Configuration provided for unselected sources: "
            + ", ".join(sorted(unexpected_config))
        )

    for source, kwargs in adapter_kwargs.items():
        if not isinstance(kwargs, Mapping):
            raise TypeError(
                f"Adapter arguments for {source!r} must be a mapping"
            )

    aggregated_records: list[EvidenceRecord] = []
    executions: list[AdapterExecution] = []

    for source in selected_sources:
        kwargs = dict(adapter_kwargs.get(source, {}))

        try:
            # Adapter lookup is inside the execution boundary so that
            # lookup and invocation failures are both reported.
            adapter = get_adapter(source)
            records = adapter(**kwargs)

            if not isinstance(records, list):
                raise TypeError(
                    "Adapter must return a list of EvidenceRecord objects"
                )

            if not all(
                isinstance(record, EvidenceRecord)
                for record in records
            ):
                raise TypeError(
                    "Adapter returned an invalid evidence record"
                )

            if any(record.source != source for record in records):
                raise ValueError(
                    "Adapter returned records with mismatched source IDs"
                )

        except Exception as exc:
            executions.append(
                AdapterExecution(
                    source=source,
                    success=False,
                    record_count=0,
                    error_type=type(exc).__name__,
                    error_message=str(exc),
                )
            )
            continue

        aggregated_records.extend(records)

        executions.append(
            AdapterExecution(
                source=source,
                success=True,
                record_count=len(records),
            )
        )

    return IngestionResult(
        records=tuple(aggregated_records),
        executions=tuple(executions),
    )
