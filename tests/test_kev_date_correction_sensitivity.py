
import datetime as dt

import pandas as pd

from vexis.kev_date_correction_sensitivity import (
    changed_label_rows,
    load_event_date_scenarios,
    paired_summary,
)

D = dt.date


def test_event_date_scenarios_use_first_membership_interval():
    intervals = pd.DataFrame([
        {
            "cve": "CVE-X",
            "present_from": "2025-02-01",
            "date_added_first": "2025-02-03",
            "date_added": "2025-02-02",
        },
        {
            # A later re-addition must not replace the first interval.
            "cve": "CVE-X",
            "present_from": "2025-05-01",
            "date_added_first": "2025-05-02",
            "date_added": "2025-05-02",
        },
        {
            "cve": "CVE-Y",
            "present_from": "2025-03-01",
            "date_added_first": "2025-03-01",
            "date_added": "2025-03-01",
        },
    ])

    initial, corrected = load_event_date_scenarios(intervals)

    assert initial == {
        "CVE-X": D(2025, 2, 3),
        "CVE-Y": D(2025, 3, 1),
    }
    assert corrected == {
        "CVE-X": D(2025, 2, 2),
        "CVE-Y": D(2025, 3, 1),
    }


def test_changed_label_rows_identify_real_population_impact():
    day = D(2025, 1, 1)

    rows = changed_label_rows(
        scored={"CVE-X"},
        initial_population={"CVE-X"},
        corrected_population={"CVE-X"},
        initial_dates={"CVE-X": D(2025, 2, 1)},
        corrected_dates={"CVE-X": D(2025, 1, 31)},
        day=day,
        horizon=30,
        delay=0,
        common_day=True,
    )

    assert len(rows) == 1
    row = rows[0]
    assert row["initial_label"] == 0
    assert row["corrected_label"] == 1
    assert row["transition"] == "negative_to_positive"
    assert row["scored"]
    assert row["in_initial_population"]
    assert row["in_corrected_population"]
    assert row["affects_evaluation"]


def test_raw_label_change_not_scored_is_not_evaluation_impact():
    rows = changed_label_rows(
        scored=set(),
        initial_population=set(),
        corrected_population=set(),
        initial_dates={"CVE-X": D(2025, 2, 1)},
        corrected_dates={"CVE-X": D(2025, 1, 31)},
        day=D(2025, 1, 1),
        horizon=30,
        delay=0,
        common_day=True,
    )

    assert len(rows) == 1
    assert not rows[0]["scored"]
    assert not rows[0]["affects_evaluation"]


def test_paired_summary_reports_prevalence_difference():
    initial = pd.DataFrame([
        {
            "day": D(2025, 1, 1),
            "horizon": 30,
            "delay_days": 0,
            "population": 100,
            "positives": 2,
            "prevalence": 0.02,
        },
    ])
    corrected = pd.DataFrame([
        {
            "day": D(2025, 1, 1),
            "horizon": 30,
            "delay_days": 0,
            "population": 100,
            "positives": 3,
            "prevalence": 0.03,
        },
    ])

    result = paired_summary(initial, corrected, "test").iloc[0]

    assert result["initial_positives"] == 2
    assert result["corrected_positives"] == 3
    assert result["positive_count_difference"] == 1
    assert abs(result["prevalence_difference_pp"] - 1.0) < 1e-12
