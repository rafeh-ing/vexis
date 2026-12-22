
"""EPSS availability-delay sensitivity analysis.

Compares delays of 0, 1 and 2 days for 30- and 90-day
KEV prediction horizons.

Tier B: dateAdded-based approximation.
Tier A: historical KEV mirror membership at the actual UTC cutoff.

The denominator uses actual EPSS-scored CVE identifiers.
The common-day comparison keeps observation dates identical
across all three delay scenarios.
"""
import datetime as dt

import pandas as pd

from vexis import epss_data as E
from vexis import kev_history as K
from vexis import labels as L
from vexis.config import INTERIM, ROOT

DELAYS = (0, 1, 2)
HORIZONS = (30, 90)


def load_event_dates(intervals):
    """Final dateAdded per CVE, consistent with the existing base-rate analysis."""
    ordered = intervals.sort_values("present_from")
    latest = ordered.groupby("cve")["date_added"].last()

    return {
        cve: dt.date.fromisoformat(date_added)
        for cve, date_added in latest.items()
    }


def eligible_days(inventory, horizon, delay, epss_days):
    """Observation days with complete delayed prediction windows."""
    result = set()

    for value in inventory["file_date"]:
        day = dt.date.fromisoformat(str(value))

        if not L.in_primary_period(day):
            continue

        if not L.is_observation_day(day, epss_days):
            continue

        if L.horizon_valid_at_delay(day, horizon, delay):
            result.add(day)

    return result


def kev_members(intervals, event_dates, day, delay):
    """Return KEV membership at the actual delayed observation cutoff."""
    if L.tier(day) == "A":
        return K.known_at(
            intervals,
            L.observation_cutoff(day, delay),
        )

    return L.kev_members_tier_b_at_delay(
        event_dates,
        day,
        delay,
    )


def daily_result(scored, known, event_dates, day, horizon, delay):
    """Calculate eligible population and positives for one observation."""
    population = scored - known

    start = day + dt.timedelta(days=1 + delay)
    end = day + dt.timedelta(days=horizon + delay)

    positives = sum(
        1
        for cve in population
        if cve in event_dates
        and start <= event_dates[cve] <= end
    )

    return {
        "day": day,
        "year": day.year,
        "horizon": horizon,
        "delay_days": delay,
        "population": len(population),
        "positives": positives,
        "prevalence": positives / len(population) if population else float("nan"),
    }


def summarize(daily, scope):
    """Aggregate daily results without hiding class imbalance."""
    if daily.empty:
        return pd.DataFrame()

    out = (
        daily.groupby(["horizon", "delay_days", "year"])
        .agg(
            days=("day", "nunique"),
            mean_population=("population", "mean"),
            mean_positives=("positives", "mean"),
            mean_daily_prevalence=("prevalence", "mean"),
            total_population=("population", "sum"),
            total_positives=("positives", "sum"),
        )
        .reset_index()
    )

    out["pooled_prevalence"] = (
        out["total_positives"] / out["total_population"]
    )
    out.insert(0, "scope", scope)

    return out


def main():
    intervals = pd.read_parquet(INTERIM / "kev_intervals.parquet")
    inventory = E.load_epss_inventory()

    inventory["file_date"] = inventory["file_date"].astype(str)

    epss_days = {
        dt.date.fromisoformat(value)
        for value in inventory["file_date"]
    }

    event_dates = load_event_dates(intervals)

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

    print("Valid observation days:")
    for horizon in HORIZONS:
        for delay in DELAYS:
            print(
                f"  H={horizon}, delay={delay}: "
                f"{len(valid[(horizon, delay)])}"
            )
        print(f"  H={horizon}, common days: {len(common[horizon])}")

    rows_all = []
    rows_common = []

    # Read each daily EPSS file only once.
    days_to_process = set.union(
        *(valid[(h, delay)] for h in HORIZONS for delay in DELAYS)
    )

    for day in sorted(days_to_process):
        scored = set(E.load_epss_day(day)["cve"])

        for horizon in HORIZONS:
            for delay in DELAYS:
                if day not in valid[(horizon, delay)]:
                    continue

                known = kev_members(
                    intervals, event_dates, day, delay
                )

                result = daily_result(
                    scored, known, event_dates,
                    day, horizon, delay,
                )

                rows_all.append(result)

                if day in common[horizon]:
                    rows_common.append(result)

    all_df = pd.DataFrame(rows_all)
    common_df = pd.DataFrame(rows_common)

    summary = pd.concat(
        [
            summarize(all_df, "all_eligible_days"),
            summarize(common_df, "common_days"),
        ],
        ignore_index=True,
    )

    output = ROOT / "reports" / "tables"
    output.mkdir(parents=True, exist_ok=True)

    daily_path = output / "L0_02_epss_delay_sensitivity_daily.csv"
    summary_path = output / "L0_02_epss_delay_sensitivity.csv"

    all_df.to_csv(daily_path, index=False)
    summary.to_csv(summary_path, index=False)

    print("\nSensitivity summary:")
    print(
        summary.round(8).to_string(index=False)
    )

    print(f"\nDaily results: {daily_path}")
    print(f"Summary:       {summary_path}")


if __name__ == "__main__":
    main()
