
"""Sensitivity of EPSS-to-KEV labels to later dateAdded corrections.

The existing corrected-date analysis remains primary. This module compares
it with the first-observed dateAdded and measures actual evaluation-population
impact, not just raw label transitions.
"""
import datetime as dt

import pandas as pd

from vexis import epss_data as E
from vexis import labels as L
from vexis.config import INTERIM, ROOT
from vexis.epss_delay_sensitivity import (
    DELAYS,
    HORIZONS,
    daily_result,
    eligible_days,
    kev_members,
)


def _as_date(value):
    if pd.isna(value):
        raise ValueError("Missing dateAdded value in KEV intervals")
    return dt.date.fromisoformat(str(value)[:10])


def load_event_date_scenarios(intervals):
    """Return first-observed and final dateAdded for each first membership.

    Re-additions must not overwrite the correction history of the first
    continuous membership interval.
    """
    ordered = intervals.sort_values(["cve", "present_from"])
    first_intervals = ordered.drop_duplicates("cve", keep="first")

    initial = {
        row.cve: _as_date(row.date_added_first)
        for row in first_intervals.itertuples()
    }
    corrected = {
        row.cve: _as_date(row.date_added)
        for row in first_intervals.itertuples()
    }

    return initial, corrected


def changed_label_rows(
    scored,
    initial_population,
    corrected_population,
    initial_dates,
    corrected_dates,
    day,
    horizon,
    delay,
    common_day,
):
    """Return raw label changes and whether they affect this evaluation."""
    rows = []

    changed_cves = (
        set(initial_dates) & set(corrected_dates)
    )

    for cve in sorted(changed_cves):
        initial_date = initial_dates[cve]
        corrected_date = corrected_dates[cve]

        if initial_date == corrected_date:
            continue

        initial_label = L.label_at_delay(
            initial_date, day, horizon, delay
        )
        corrected_label = L.label_at_delay(
            corrected_date, day, horizon, delay
        )

        if initial_label == corrected_label:
            continue

        in_initial = cve in initial_population
        in_corrected = cve in corrected_population
        is_scored = cve in scored

        rows.append({
            "cve": cve,
            "day": day,
            "tier": L.tier(day),
            "horizon": horizon,
            "delay_days": delay,
            "initial_date_added": initial_date,
            "corrected_date_added": corrected_date,
            "initial_label": initial_label,
            "corrected_label": corrected_label,
            "transition": (
                "negative_to_positive"
                if initial_label == 0
                else "positive_to_negative"
            ),
            "scored": is_scored,
            "in_initial_population": in_initial,
            "in_corrected_population": in_corrected,
            "affects_evaluation": (
                is_scored and (in_initial or in_corrected)
            ),
            "common_day": common_day,
        })

    return rows


def paired_summary(initial_daily, corrected_daily, scope):
    """Compare aggregate evaluation counts and pooled prevalence."""
    keys = ["horizon", "delay_days"]

    def aggregate(frame, prefix):
        if frame.empty:
            return pd.DataFrame(columns=[
                *keys,
                f"{prefix}_days",
                f"{prefix}_population",
                f"{prefix}_positives",
                f"{prefix}_prevalence",
                f"{prefix}_mean_daily_prevalence",
            ])

        result = (
            frame.groupby(keys)
            .agg(
                **{
                    f"{prefix}_days": ("day", "nunique"),
                    f"{prefix}_population": ("population", "sum"),
                    f"{prefix}_positives": ("positives", "sum"),
                    f"{prefix}_mean_daily_prevalence": (
                        "prevalence", "mean"
                    ),
                }
            )
            .reset_index()
        )
        result[f"{prefix}_prevalence"] = (
            result[f"{prefix}_positives"]
            / result[f"{prefix}_population"]
        )
        return result

    left = aggregate(initial_daily, "initial")
    right = aggregate(corrected_daily, "corrected")

    result = left.merge(right, on=keys, how="outer")
    result.insert(0, "scope", scope)

    result["positive_count_difference"] = (
        result["corrected_positives"] - result["initial_positives"]
    )
    result["prevalence_difference_pp"] = (
        result["corrected_prevalence"]
        - result["initial_prevalence"]
    ) * 100

    return result


def main():
    intervals = pd.read_parquet(INTERIM / "kev_intervals.parquet")
    inventory = E.load_epss_inventory()
    inventory["file_date"] = inventory["file_date"].astype(str)

    epss_days = {
        dt.date.fromisoformat(value)
        for value in inventory["file_date"]
    }

    initial_dates, corrected_dates = load_event_date_scenarios(intervals)

    changed_cves = {
        cve for cve in initial_dates
        if initial_dates[cve] != corrected_dates[cve]
    }

    print(f"CVEs with changed dateAdded: {len(changed_cves)}")

    valid = {
        (horizon, delay): eligible_days(
            inventory, horizon, delay, epss_days
        )
        for horizon in HORIZONS
        for delay in DELAYS
    }
    common = {
        horizon: set.intersection(
            *(valid[(horizon, delay)] for delay in DELAYS)
        )
        for horizon in HORIZONS
    }

    days_to_process = set.union(
        *(valid[(h, delay)] for h in HORIZONS for delay in DELAYS)
    )

    initial_all = []
    corrected_all = []
    initial_common = []
    corrected_common = []
    changed_rows = []

    for day in sorted(days_to_process):
        scored = set(E.load_epss_day(day)["cve"])

        for horizon in HORIZONS:
            for delay in DELAYS:
                if day not in valid[(horizon, delay)]:
                    continue

                initial_known = kev_members(
                    intervals, initial_dates, day, delay
                )
                corrected_known = kev_members(
                    intervals, corrected_dates, day, delay
                )

                initial_population = scored - initial_known
                corrected_population = scored - corrected_known

                initial_result = daily_result(
                    scored, initial_known, initial_dates,
                    day, horizon, delay,
                )
                corrected_result = daily_result(
                    scored, corrected_known, corrected_dates,
                    day, horizon, delay,
                )

                initial_all.append(initial_result)
                corrected_all.append(corrected_result)

                is_common = day in common[horizon]
                if is_common:
                    initial_common.append(initial_result)
                    corrected_common.append(corrected_result)

                changed_rows.extend(changed_label_rows(
                    scored,
                    initial_population,
                    corrected_population,
                    initial_dates,
                    corrected_dates,
                    day,
                    horizon,
                    delay,
                    is_common,
                ))

    initial_all_df = pd.DataFrame(initial_all)
    corrected_all_df = pd.DataFrame(corrected_all)
    initial_common_df = pd.DataFrame(initial_common)
    corrected_common_df = pd.DataFrame(corrected_common)

    summaries = pd.concat([
        paired_summary(initial_all_df, corrected_all_df, "all_eligible_days"),
        paired_summary(
            initial_common_df, corrected_common_df, "common_days"
        ),
    ], ignore_index=True)

    changed_df = pd.DataFrame(changed_rows)

    output = ROOT / "reports" / "tables"
    output.mkdir(parents=True, exist_ok=True)

    detail_path = output / "L0_02_kev_date_correction_sensitivity.csv"
    summary_path = (
        output / "L0_02_kev_date_correction_sensitivity_summary.csv"
    )

    changed_df.to_csv(detail_path, index=False)
    summaries.to_csv(summary_path, index=False)

    print("\nChanged label instances:", len(changed_df))
    if not changed_df.empty:
        print("\nTransitions:")
        print(changed_df["transition"].value_counts().to_string())

        print("\nBy CVE:")
        print(
            changed_df.groupby("cve")
            .agg(
                changed_labels=("cve", "size"),
                affected_evaluation_rows=("affects_evaluation", "sum"),
            )
            .to_string()
        )

        print("\nChanged labels affecting an evaluation population:",
              int(changed_df["affects_evaluation"].sum()))

    print("\nAggregate comparison:")
    print(summaries.round(8).to_string(index=False))
    print(f"\nDetail:  {detail_path}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()
