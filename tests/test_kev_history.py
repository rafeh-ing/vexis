
import datetime as dt

import pandas as pd
import pytest

from vexis.kev_history import known_at, known_at_release

UTC = dt.timezone.utc


def make_snapshot(release, cves, ok=True):
    return {
        "ok": ok,
        "release_utc": release,
        "cves": tuple(sorted(cves)) if cves is not None else None,
    }


@pytest.fixture
def snapshots():
    return pd.DataFrame([
        make_snapshot(
            dt.datetime(2025, 1, 1, tzinfo=UTC),
            {"CVE-A"},
        ),
        make_snapshot(
            dt.datetime(2025, 1, 3, tzinfo=UTC),
            {"CVE-A", "CVE-B"},
        ),
        make_snapshot(None, None, ok=False),
    ])


def test_release_before_first_snapshot_raises(snapshots):
    t = dt.datetime(2024, 12, 31, 23, 59, tzinfo=UTC)

    with pytest.raises(ValueError, match="no valid release snapshot"):
        known_at_release(snapshots, t)


def test_release_exact_timestamp_is_included(snapshots):
    t = dt.datetime(2025, 1, 3, tzinfo=UTC)

    assert known_at_release(snapshots, t) == {
        "CVE-A",
        "CVE-B",
    }


def test_release_before_next_snapshot_uses_previous(snapshots):
    t = dt.datetime(2025, 1, 2, 23, 59, tzinfo=UTC)

    assert known_at_release(snapshots, t) == {"CVE-A"}


def test_release_after_snapshot_uses_latest(snapshots):
    t = dt.datetime(2025, 1, 5, tzinfo=UTC)

    assert known_at_release(snapshots, t) == {
        "CVE-A",
        "CVE-B",
    }


def test_release_rejects_naive_cutoff(snapshots):
    t = dt.datetime(2025, 1, 3)

    with pytest.raises(ValueError, match="timezone-aware"):
        known_at_release(snapshots, t)


def test_release_rejects_conflicting_same_timestamp():
    t = dt.datetime(2025, 1, 3, tzinfo=UTC)

    data = pd.DataFrame([
        make_snapshot(t, {"CVE-A"}),
        make_snapshot(t, {"CVE-B"}),
    ])

    with pytest.raises(ValueError, match="conflicting"):
        known_at_release(data, t)


def test_mirror_known_at_unchanged():
    start = dt.datetime(2025, 1, 1, tzinfo=UTC)
    end = dt.datetime(2025, 1, 4, tzinfo=UTC)

    intervals = pd.DataFrame([
        {
            "cve": "CVE-A",
            "present_from": start,
            "present_until": pd.NaT,
        },
        {
            "cve": "CVE-B",
            "present_from": start,
            "present_until": end,
        },
    ])

    assert known_at(
        intervals,
        dt.datetime(2025, 1, 3, tzinfo=UTC),
    ) == {"CVE-A", "CVE-B"}

    assert known_at(
        intervals,
        dt.datetime(2025, 1, 4, tzinfo=UTC),
    ) == {"CVE-A"}
