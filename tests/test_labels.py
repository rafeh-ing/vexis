import datetime as dt
import pytest
from vexis import labels as L

D = dt.date
UTC = dt.timezone.utc

def test_cutoff_is_next_midnight_utc():
    assert L.cutoff(D(2025, 3, 17)) == dt.datetime(2025, 3, 18, tzinfo=UTC)

def test_cutoff_crosses_month_end_and_leap_day():
    assert L.cutoff(D(2024, 2, 29)) == dt.datetime(2024, 3, 1, tzinfo=UTC)
    assert L.cutoff(D(2025, 12, 31)) == dt.datetime(2026, 1, 1, tzinfo=UTC)

def test_label_window_is_d_plus_1_to_d_plus_H_inclusive():
    d = D(2025, 4, 1)
    assert L.label(D(2025, 4, 2), d, 30) == 1          # d+1
    assert L.label(D(2025, 5, 1), d, 30) == 1          # d+30
    assert L.label(D(2025, 5, 2), d, 30) == 0          # d+31
    assert L.label(D(2025, 4, 1), d, 30) == 0          # listed on day d: already known at T
    assert L.label(D(2025, 3, 31), d, 30) == 0
    assert L.label(D(2025, 5, 2), d, 90) == 1          # same date, longer horizon

def test_unknown_horizon_raises():
    with pytest.raises(ValueError):
        L.label(D(2025, 4, 2), D(2025, 4, 1), 60)

def test_tier_boundary():
    assert L.tier(D(2025, 3, 16)) == "B" and L.tier(D(2025, 3, 17)) == "A"

def test_primary_period_boundary():
    assert not L.in_primary_period(D(2022, 12, 30)) and L.in_primary_period(D(2022, 12, 31))

def test_censoring_boundaries_match_d006():
    assert L.horizon_valid(D(2026, 11, 4), 30) and not L.horizon_valid(D(2026, 11, 5), 30)
    assert L.horizon_valid(D(2026, 9, 5), 90) and not L.horizon_valid(D(2026, 9, 6), 90)

def test_censoring_uses_given_cutoff():
    assert L.horizon_valid(D(2025, 1, 1), 30, censor=D(2025, 1, 31))
    assert not L.horizon_valid(D(2025, 1, 2), 30, censor=D(2025, 1, 31))

def test_gap_and_missing_days_are_not_observation_days():
    days = {D(2022, 7, 13), D(2022, 7, 15), D(2024, 12, 1)}
    assert L.is_observation_day(D(2022, 7, 13), days)
    assert not L.is_observation_day(D(2022, 7, 14), days)     # gap day, no file
    assert not L.is_observation_day(D(2024, 12, 1), days)     # gap day even if a file were present
    assert not L.is_observation_day(D(2022, 7, 16), days)     # no file

def test_month_origins():
    assert L.month_origins(D(2023, 1, 15), D(2023, 4, 1)) == [D(2023, 2, 1), D(2023, 3, 1), D(2023, 4, 1)]
    assert L.month_origins(D(2023, 1, 1), D(2023, 2, 1)) == [D(2023, 1, 1), D(2023, 2, 1)]
    assert L.month_origins(D(2022, 11, 15), D(2023, 2, 1)) == [D(2022, 12, 1), D(2023, 1, 1), D(2023, 2, 1)]
    assert L.month_origins(D(2023, 1, 2), D(2023, 1, 20)) == []

def test_embargo_boundary():
    days = [D(2025, 5, 2), D(2025, 5, 3)]
    assert L.train_days(D(2025, 6, 1), days, 30) == [D(2025, 5, 2)]    # d+30 == origin is allowed, d+30 > origin is not

def test_embargo_partitions_every_day_for_every_origin_and_horizon():
    days = [D(2024, 1, 1) + dt.timedelta(days=i) for i in range(400)]
    for origin in L.month_origins(D(2024, 6, 1), D(2025, 1, 1)):
        for H in L.HORIZONS:
            kept = set(L.train_days(origin, days, H))
            for d in days:
                window_end = d + dt.timedelta(days=H)
                assert (d in kept) == (window_end <= origin)
                if d in kept:
                    assert window_end <= origin          # no label window extends past the origin

def test_population_removes_entries_listed_at_or_before_the_day():
    d = D(2025, 4, 1)
    added = {"X": d - dt.timedelta(days=5), "T0": d, "Y": d + dt.timedelta(days=10), "Z": d + dt.timedelta(days=100)}
    members = L.kev_members_tier_b(added, d)
    assert members == {"X", "T0"}                       # dateAdded == d is known from T = d+1
    pop = L.population({"X", "T0", "Y", "Z", "N"}, members)
    assert pop == {"Y", "Z", "N"}

def test_future_listing_is_not_visible_in_the_past_but_gives_the_label():
    d = D(2025, 4, 1)
    added = {"Y": d + dt.timedelta(days=10)}
    assert "Y" not in L.kev_members_tier_b(added, d)
    assert L.label(added["Y"], d, 30) == 1
    assert L.label(added["Y"], d - dt.timedelta(days=40), 30) == 0   # outside that earlier window

def test_require_known_by():
    T = L.cutoff(D(2025, 4, 1))
    L.require_known_by(T, [])
    L.require_known_by(T, [T - dt.timedelta(seconds=1), T])           # <= T allowed (D-006); the NVD replay uses < T
    with pytest.raises(ValueError):
        L.require_known_by(T, [T + dt.timedelta(seconds=1)])

def test_features_from_the_future_are_rejected():
    T = L.cutoff(D(2025, 4, 1))
    times = [dt.datetime(2025, 3, 1, tzinfo=UTC), dt.datetime(2025, 4, 5, tzinfo=UTC)]
    with pytest.raises(ValueError):
        L.require_known_by(T, times)
@pytest.mark.parametrize(
    ("delay", "expected"),
    [
        (0, dt.datetime(2025, 4, 2, tzinfo=UTC)),
        (1, dt.datetime(2025, 4, 3, tzinfo=UTC)),
        (2, dt.datetime(2025, 4, 4, tzinfo=UTC)),
    ],
)
def test_observation_cutoff_at_delay(delay, expected):
    assert L.observation_cutoff(D(2025, 4, 1), delay) == expected


def test_baseline_delayed_functions_match_existing_rules():
    d = D(2025, 4, 1)
    added = {
        "OLD": D(2025, 3, 31),
        "TODAY": D(2025, 4, 1),
        "NEXT": D(2025, 4, 2),
    }

    assert L.observation_cutoff(d, 0) == L.cutoff(d)
    assert L.label_at_delay(D(2025, 4, 2), d, 30, 0) == L.label(
        D(2025, 4, 2), d, 30
    )
    assert L.kev_members_tier_b_at_delay(added, d, 0) == (
        L.kev_members_tier_b(added, d)
    )
    assert L.horizon_valid_at_delay(d, 30, 0) == L.horizon_valid(d, 30)


def test_delayed_label_window_moves_forward():
    d = D(2025, 4, 1)

    assert L.label_at_delay(D(2025, 4, 2), d, 30, 0) == 1
    assert L.label_at_delay(D(2025, 4, 2), d, 30, 1) == 0

    assert L.label_at_delay(D(2025, 4, 3), d, 30, 1) == 1
    assert L.label_at_delay(D(2025, 5, 2), d, 30, 1) == 1
    assert L.label_at_delay(D(2025, 5, 3), d, 30, 1) == 0

    assert L.label_at_delay(D(2025, 4, 4), d, 30, 2) == 1
    assert L.label_at_delay(D(2025, 4, 4), d, 30, 2) == 1
    assert L.label_at_delay(D(2025, 5, 3), d, 30, 2) == 1
    assert L.label_at_delay(D(2025, 5, 4), d, 30, 2) == 0



def test_delayed_population_uses_delayed_kev_cutoff():
    d = D(2025, 4, 1)
    added = {
        "OLD": D(2025, 4, 1),
        "D1": D(2025, 4, 2),
        "D2": D(2025, 4, 3),
        "FUTURE": D(2025, 4, 4),
    }

    assert L.kev_members_tier_b_at_delay(added, d, 0) == {"OLD"}
    assert L.kev_members_tier_b_at_delay(added, d, 1) == {"OLD", "D1"}
    assert L.kev_members_tier_b_at_delay(added, d, 2) == {
        "OLD", "D1", "D2"
    }


def test_delayed_censoring():
    censor = D(2025, 5, 31)
    d = D(2025, 5, 1)

    assert L.horizon_valid_at_delay(d, 30, 0, censor)
    assert not L.horizon_valid_at_delay(d, 30, 1, censor)
    assert not L.horizon_valid_at_delay(d, 30, 2, censor)


@pytest.mark.parametrize("delay", [-1, 1.5, "1", True])
def test_invalid_delay_rejected(delay):
    with pytest.raises((TypeError, ValueError)):
        L.observation_cutoff(D(2025, 4, 1), delay)
