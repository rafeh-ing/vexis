"""I2 observation rules of D-006 as pure functions (no data access).
Dates are datetime.date; instants are tz-aware UTC datetimes."""
import datetime as dt

HORIZONS = (30, 90)
CENSOR_KEV = dt.date(2026, 12, 4)        # C_KEV: mirror HEAD 3e9ea62 (D-006 item 6)
TIER_A_START = dt.date(2025, 3, 17)      # D-006 amendment 12
PRIMARY_START = dt.date(2022, 12, 31)    # D-006 item 5
GAP_DAYS = frozenset({dt.date(2022, 7, 14), dt.date(2024, 12, 1)})   # D-005, D-006 item 11
ONE = dt.timedelta(days=1)


def _horizon(H):
    if H not in HORIZONS:
        raise ValueError(f"horizon must be one of {HORIZONS}, got {H}")
    return dt.timedelta(days=H)


def cutoff(d):
    """Instant T of the observation of day d: (d+1) 00:00 UTC (D-004, D-006 item 1)."""
    return dt.datetime.combine(d + ONE, dt.time(0), tzinfo=dt.timezone.utc)


def tier(d):
    return "A" if d >= TIER_A_START else "B"


def in_primary_period(d):
    return d >= PRIMARY_START


def label(date_added, d, H):
    """1 iff dateAdded in [d+1, d+H]. An entry listed on or before d gives 0 and must be removed by population()."""
    return int(d + ONE <= date_added <= d + _horizon(H))


def kev_members_tier_b(date_added_by_cve, d):
    """Tier B state of KEV at T: every entry with dateAdded <= d (D-006 item 3)."""
    return {c for c, da in date_added_by_cve.items() if da <= d}


def population(scored, kev_at_T):
    """CVEs scored in the EPSS file of day d and not in KEV at T."""
    return set(scored) - set(kev_at_T)


def horizon_valid(d, H, censor=CENSOR_KEV):
    """Censoring: day d is usable iff d+H <= C_KEV (D-006 item 6)."""
    return d + _horizon(H) <= censor


def is_observation_day(d, epss_days):
    """A day without an EPSS file is not an observation day (D-006 item 11)."""
    return d in epss_days and d not in GAP_DAYS


def _next_month(d):
    return dt.date(d.year + (d.month == 12), d.month % 12 + 1, 1)


def month_origins(first, last):
    """Evaluation origins: the first day of each month in [first, last] (D-006 item 7)."""
    d = dt.date(first.year, first.month, 1)
    if d < first:
        d = _next_month(d)
    out = []
    while d <= last:
        out.append(d)
        d = _next_month(d)
    return out


def train_days(origin, days, H):
    """Embargo: training rows are days d with d+H <= origin; no label window extends past the origin."""
    h = _horizon(H)
    return [d for d in days if d + h <= origin]


def require_known_by(T, knowledge_times):
    """Raise if any input has a knowledge time later than T (D-006 item 1: knowledge time <= T)."""
    late = [t for t in knowledge_times if t > T]
    if late:
        raise ValueError(f"{len(late)} input(s) known after the cut-off {T}: first {min(late)}")
def _delay_days(delay_days):
    """Validate the number of full days by which EPSS availability is delayed."""
    if isinstance(delay_days, bool) or not isinstance(delay_days, int):
        raise TypeError("delay_days must be a non-negative integer")
    if delay_days < 0:
        raise ValueError("delay_days must be non-negative")
    return delay_days


def observation_cutoff(d, delay_days=0):
    """
    Actual UTC observation time for an EPSS file dated d.

    delay_days=0: d+1 00:00 UTC (baseline)
    delay_days=1: d+2 00:00 UTC
    delay_days=2: d+3 00:00 UTC
    """
    delay = _delay_days(delay_days)
    return cutoff(d) + dt.timedelta(days=delay)


def label_at_delay(date_added, d, H, delay_days=0):
    """
    Label relative to the delayed observation date.

    For delay k, the inclusive target window is:
        [d+1+k, d+H+k]

    This is a delayed-prediction target, not the original D-006 target.
    """
    delay = _delay_days(delay_days)
    start = d + ONE + dt.timedelta(days=delay)
    end = d + _horizon(H) + dt.timedelta(days=delay)
    return int(start <= date_added <= end)


def kev_members_tier_b_at_delay(date_added_by_cve, d, delay_days=0):
    """
    Tier B approximation of KEV membership at the delayed cutoff.

    At (d+1+k) 00:00 UTC, entries with dateAdded <= d+k
    are treated as already known.
    """
    delay = _delay_days(delay_days)
    known_through = d + dt.timedelta(days=delay)
    return {
        cve
        for cve, date_added in date_added_by_cve.items()
        if date_added <= known_through
    }


def horizon_valid_at_delay(d, H, delay_days=0, censor=CENSOR_KEV):
    """
    A delayed observation is usable only if its entire target
    window ends on or before the KEV censoring date.
    """
    delay = _delay_days(delay_days)
    end = d + _horizon(H) + dt.timedelta(days=delay)
    return end <= censor
