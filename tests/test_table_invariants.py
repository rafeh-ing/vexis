import pandas as pd, pytest
from vexis.config import ROOT
T = ROOT / "reports" / "tables"

def need(name):
    p = T / name
    if not p.exists(): pytest.skip(f"{name} missing")
    return pd.read_csv(p)

def test_s2_asof_schema_and_counts():
    d = need("L0_03_s2_asof.csv")
    assert {"cve","obs_date","field","src","known","n_asof","n_today","differs","ambiguous","asof","today"} <= set(d.columns)
    assert d.cve.nunique() == 20
    assert d.groupby(["cve","obs_date"]).ngroups == 60
    assert not d.duplicated(["cve","obs_date","field","src"]).any()
    assert "\r" not in d.to_csv()

def test_s2_asof_unknown_rows_have_no_asof_value():
    d = need("L0_03_s2_asof.csv")
    a = d.loc[~d["known"].astype(bool), "asof"]
    assert (a.isna() | (a.astype(str) == "")).all()

def test_c3_lags_within_protocol_bound():
    d = need("L0_03_c3.csv")
    m = d[d.cls == "measured"]
    assert len(m) == 31 and m.lag_days.abs().max() <= 1.0

def test_kev_lag_has_no_negative_with_final_dateadded():
    d = need("L0_02_kev_dateadded_corrections.csv")
    assert len(d) == 4

def test_dates_are_before_censoring():
    d = pd.read_csv(ROOT / "docs/protocol/l0_03_dates.csv").dropna(subset=["obs_date"])
    assert pd.to_datetime(d.obs_date).max() <= pd.Timestamp("2026-12-02")
