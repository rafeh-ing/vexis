import datetime as dt

import pandas as pd
import pytest

from vexis import epss_data as E


def valid_df():
    return pd.DataFrame({
        "cve": ["CVE-2025-1234", "CVE-2025-5678"],
        "epss": [0.1, 0.9],
        "percentile": [0.5, 0.99],
    })


def test_valid_dataset():
    assert E.validate_epss_day(valid_df()).shape == (2, 3)


def test_missing_column_rejected():
    with pytest.raises(ValueError, match="Missing EPSS columns"):
        E.validate_epss_day(valid_df().drop(columns="percentile"))


def test_duplicate_cve_rejected():
    df = valid_df()
    df.loc[1, "cve"] = df.loc[0, "cve"]

    with pytest.raises(ValueError, match="duplicate"):
        E.validate_epss_day(df)


def test_missing_cve_rejected():
    df = valid_df()
    df.loc[0, "cve"] = None

    with pytest.raises(ValueError, match="missing CVE"):
        E.validate_epss_day(df)


def test_invalid_cve_format_rejected():
    df = valid_df()
    df.loc[0, "cve"] = "NOT-A-CVE"

    with pytest.raises(ValueError, match="malformed"):
        E.validate_epss_day(df)


@pytest.mark.parametrize("column", ["epss", "percentile"])
@pytest.mark.parametrize("value", [-0.1, 1.1, "invalid"])
def test_invalid_scores_rejected(column, value):
    df = valid_df()
    df[column] = df[column].astype(object)
    df.loc[0, column] = value

    with pytest.raises((ValueError, TypeError)):
        E.validate_epss_day(df)


def test_empty_dataset_rejected():
    with pytest.raises(ValueError, match="empty"):
        E.validate_epss_day(valid_df().iloc[0:0])


def test_load_real_day():
    df = E.load_epss_day(dt.date(2025, 3, 17))

    assert set(df.columns) >= {"cve", "epss", "percentile"}
    assert not df["cve"].duplicated().any()


def test_metadata_real_day():
    metadata = E.get_epss_metadata(dt.date(2025, 3, 17))

    assert metadata["model_version"] == "v2025.03.14"
    assert metadata["score_date"] == "2025-03-17T12:55:00Z"
