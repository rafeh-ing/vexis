"""Common evidence record contract for VEXIS ingestion."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping
import re


def _validate_timestamp(name: str, value: datetime | None) -> None:
    if value is None:
        return
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True)
class EvidenceRecord:
    """A source-specific observation with shared identity and provenance."""

    source: str
    record_type: str
    entity_id: str
    source_time: datetime | None
    source_time_type: str
    source_ref: str
    source_url: str | None = None
    source_sha256: str | None = None
    payload: Mapping[str, Any] = field(default_factory=dict)
    retrieved_at: datetime | None = None

    def __post_init__(self):
        for name in (
            "source", "record_type", "entity_id",
            "source_time_type", "source_ref",
        ):
            if not getattr(self, name).strip():
                raise ValueError(f"{name} cannot be empty")

        _validate_timestamp("source_time", self.source_time)
        _validate_timestamp("retrieved_at", self.retrieved_at)

        if self.source_sha256 is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", self.source_sha256):
                raise ValueError(
                    "source_sha256 must be a lowercase SHA-256 hex digest"
                )

        if not isinstance(self.payload, Mapping):
            raise TypeError("payload must be a mapping")
