import pandas as pd
import pytest
from vexis.kev_history import known_at

def iv(rows):
    return pd.DataFrame({
        "cve": [r[0] for r in rows],
        "present_from": pd.to_datetime([r[1] for r in rows], utc=True),
        "present_until": pd.to_datetime([r[2] for r in rows], utc=True),
    })

def t(s):
    return pd.Timestamp(s, tz="UTC")

I = iv([("CVE-A", "2025-02-01T10:00:00", None),
        ("CVE-B", "2025-02-01T10:00:00", "2025-03-01T00:00:00"),
        ("CVE-C", "2025-04-01T00:00:00", None)])

def test_before_history_raises_not_empty_set():
    with pytest.raises(ValueError):
        known_at(I, t("2025-01-31T23:59:59"))

def test_exactly_at_first_commit_is_allowed():
    assert known_at(I, t("2025-02-01T10:00:00")) == {"CVE-A", "CVE-B"}

def test_entry_not_yet_present_is_excluded():
    assert "CVE-C" not in known_at(I, t("2025-03-31T23:59:59"))
    assert "CVE-C" in known_at(I, t("2025-04-01T00:00:00"))

def test_removed_entry_is_present_before_removal_and_gone_at_removal_instant():
    assert "CVE-B" in known_at(I, t("2025-02-28T23:59:59"))
    assert "CVE-B" not in known_at(I, t("2025-03-01T00:00:00"))

def test_readded_entry_uses_both_intervals():
    J = iv([("CVE-R", "2025-02-01", "2025-03-01"), ("CVE-R", "2025-05-01", None)])
    assert "CVE-R" in known_at(J, t("2025-02-15"))
    assert "CVE-R" not in known_at(J, t("2025-04-01"))
    assert "CVE-R" in known_at(J, t("2025-06-01"))

def test_future_state_never_visible_in_the_past():
    assert known_at(I, t("2025-02-02")) == {"CVE-A", "CVE-B"}
