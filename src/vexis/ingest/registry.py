"""Registry of supported VEXIS evidence adapters."""

from types import MappingProxyType

from vexis.ingest.adapters.epss import load_epss_records
from vexis.ingest.adapters.kev import load_kev_records
from vexis.ingest.adapters.nvd_history import load_nvd_history_records
from vexis.ingest.adapters.cvelist_commits import (
    load_cvelist_commit_records,
)


ADAPTERS = MappingProxyType({
    "epss": load_epss_records,
    "cisa_kev": load_kev_records,
    "nvd_cvehistory": load_nvd_history_records,
    "cvelist_commits": load_cvelist_commit_records,
})


def get_adapter(source: str):
    """Return the registered loader for an evidence source."""
    try:
        return ADAPTERS[source]
    except KeyError as exc:
        available = ", ".join(ADAPTERS)
        raise ValueError(
            f"Unknown evidence source {source!r}. "
            f"Available sources: {available}"
        ) from exc


def list_adapters() -> tuple[str, ...]:
    """Return registered source identifiers."""
    return tuple(ADAPTERS)
