
"""L0_02 helper: reconstruct historical KEV catalogue states.

Two historical knowledge-time interpretations are retained:

1. Mirror time: UTC Git commit time.
2. Release time: CISA's declared dateReleased timestamp.

Release time is an alternative reconstruction, not independently
verified evidence of public availability.

Corrupt commits are skipped and recorded.
"""

import collections
import datetime as dt
import json
import subprocess

import pandas as pd

from vexis.config import INTERIM, RAW

REPO = RAW / "kev" / "kev-data"
FILE = "known_exploited_vulnerabilities.json"


def _git(*args):
    return subprocess.check_output(
        ["git", "-C", str(REPO), *args],
        text=True,
    )


def commits():
    """Return (sha, committer time in UTC), oldest first."""
    rows = (
        line.split("\t")
        for line in _git(
            "log",
            "--reverse",
            "--format=%H\t%cI",
            "--",
            FILE,
        ).splitlines()
    )

    return [
        (
            sha,
            dt.datetime.fromisoformat(timestamp).astimezone(
                dt.timezone.utc
            ),
        )
        for sha, timestamp in rows
    ]


def _release_time(cat):
    """Parse catalogue dateReleased as an aware UTC datetime."""
    value = cat.get("dateReleased")

    if not isinstance(value, str):
        return None

    try:
        timestamp = dt.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return None

    return timestamp.astimezone(dt.timezone.utc)


def build():
    """Replay every commit.

    Returns:
        snapshots: commit metadata and historical catalogue contents
        intervals: mirror membership intervals
        edits: dateAdded corrections
        field_edits: counts of field modifications
        schema_new: counts of newly introduced fields
    """
    snaps = []
    edits = []
    intervals = []
    open_ = {}
    prev = {}

    field_edits = collections.Counter()
    schema_new = collections.Counter()

    for sha, commit_time in commits():
        try:
            cat = json.loads(_git("show", f"{sha}:{FILE}"))

            cur = {
                vulnerability["cveID"]: vulnerability
                for vulnerability in cat["vulnerabilities"]
            }

        except (
            json.JSONDecodeError,
            KeyError,
            subprocess.CalledProcessError,
        ) as exc:
            snaps.append(
                dict(
                    sha=sha,
                    commit_utc=commit_time,
                    ok=False,
                    n=None,
                    version=None,
                    error=type(exc).__name__,
                    release_utc=None,
                    cves=None,
                )
            )
            continue

        snaps.append(
            dict(
                sha=sha,
                commit_utc=commit_time,
                ok=True,
                n=len(cur),
                version=cat.get("catalogVersion"),
                error=None,
                release_utc=_release_time(cat),
                cves=tuple(sorted(cur)),
            )
        )

        for cve, vulnerability in cur.items():
            if cve not in open_:
                open_[cve] = dict(
                    cve=cve,
                    present_from=commit_time,
                    first_sha=sha,
                    date_added_first=vulnerability["dateAdded"],
                    date_added=vulnerability["dateAdded"],
                )
                continue

            for field, value in vulnerability.items():
                if field not in prev[cve]:
                    schema_new[field] += 1
                elif prev[cve][field] != value:
                    field_edits[field] += 1

            if vulnerability["dateAdded"] != open_[cve]["date_added"]:
                edits.append(
                    dict(
                        cve=cve,
                        commit_utc=commit_time,
                        old=open_[cve]["date_added"],
                        new=vulnerability["dateAdded"],
                    )
                )

                open_[cve]["date_added"] = vulnerability["dateAdded"]

        for cve in [c for c in open_ if c not in cur]:
            intervals.append(
                {
                    **open_.pop(cve),
                    "present_until": commit_time,
                }
            )

        prev = cur

    intervals.extend(
        {
            **entry,
            "present_until": pd.NaT,
        }
        for entry in open_.values()
    )

    return dict(
        snapshots=pd.DataFrame(snaps),
        intervals=pd.DataFrame(intervals),
        edits=pd.DataFrame(edits),
        field_edits=field_edits,
        schema_new=schema_new,
    )


def known_at(intervals, t):
    """CVE IDs the GitHub mirror contained at instant t."""
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("t must be timezone-aware")

    t = t.astimezone(dt.timezone.utc)

    if t < intervals.present_from.min():
        raise ValueError(
            "no as-of KEV state before "
            f"git history starts at {intervals.present_from.min()}"
        )

    live = (
        (intervals.present_from <= t)
        & (
            intervals.present_until.isna()
            | (intervals.present_until > t)
        )
    )

    return set(intervals.loc[live, "cve"])


def known_at_release(snapshots, t):
    """CVE IDs in the latest valid catalogue snapshot released by t.

    Uses CISA's declared dateReleased timestamp rather than Git commit
    time. This is an alternative historical interpretation, not
    independently verified evidence of public availability.
    """
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("t must be timezone-aware")

    t = t.astimezone(dt.timezone.utc)

    valid = snapshots[
        snapshots["ok"]
        & snapshots["release_utc"].notna()
    ]

    eligible = valid[valid["release_utc"] <= t]

    if eligible.empty:
        raise ValueError(
            f"no valid release snapshot at or before {t}"
        )

    latest_time = eligible["release_utc"].max()
    latest = eligible[eligible["release_utc"] == latest_time]

    states = {
        frozenset(cves)
        for cves in latest["cves"]
    }

    if len(states) != 1:
        raise ValueError(
            "conflicting catalogue contents at release time "
            f"{latest_time}"
        )

    return set(next(iter(states)))


def report(snapshots, intervals, edits, field_edits, schema_new):
    """Print the mirror reconstruction and dateAdded lag report."""
    ok = snapshots[snapshots.ok]

    print(
        "mirror HEAD:",
        _git("rev-parse", "HEAD").strip(),
        "| catalogVersion:",
        ok.version.iloc[-1],
    )

    print(
        f"history: {ok.commit_utc.iloc[0]:%Y-%m-%d %H:%M}"
        f" -> {ok.commit_utc.iloc[-1]:%Y-%m-%d %H:%M} UTC"
    )

    print(
        f"commits touching the JSON: {len(snapshots)}"
        f" | parsed: {len(ok)}"
        f" | corrupt: {(~snapshots.ok).sum()}"
    )

    for _, row in snapshots[~snapshots.ok].iterrows():
        print(
            "  corrupt:",
            row.sha[:10],
            row.commit_utc,
            row.error,
        )

    print(
        f"entries: first snapshot {int(ok.n.iloc[0])},"
        f" last {int(ok.n.iloc[-1])}"
    )

    valid_release = ok.release_utc.notna().sum()

    print(
        f"valid declared release timestamps: "
        f"{valid_release}/{len(ok)}"
    )

    print("dateAdded edited after first publication:", len(edits))

    if len(edits):
        print(edits.to_string(index=False))

    gone = intervals[intervals.present_until.notna()]

    back = (
        set(gone.cve)
        & set(intervals[intervals.present_until.isna()].cve)
    )

    print(
        f"removal events: {len(gone)}"
        f" | removed and not re-added: "
        f"{len(set(gone.cve) - back)}"
    )

    print(
        "attribute edits between consecutive snapshots:",
        dict(field_edits.most_common()),
    )

    print(
        "fields introduced after entries existed (schema drift):",
        dict(schema_new),
    )

    # One row per CVE, using its first continuous membership interval.
    first = (
        intervals.sort_values("present_from")
        .drop_duplicates("cve", keep="first")
        .copy()
    )

    start = (
        pd.Timestamp(ok.commit_utc.iloc[0])
        .tz_localize(None)
        .normalize()
    )

    inwin = first[
        pd.to_datetime(first.date_added_first) > start
    ].copy()

    first_commit_day = (
        inwin.present_from
        .dt.tz_convert("UTC")
        .dt.tz_localize(None)
        .dt.normalize()
    )

    first_date_added = pd.to_datetime(
        inwin.date_added_first
    )

    last_date_added_interval = pd.to_datetime(
        inwin.date_added
    )

    lag_first = (
        first_commit_day - first_date_added
    ).dt.days

    lag_last_interval = (
        first_commit_day - last_date_added_interval
    ).dt.days

    print(
        f"entries first observed inside history window: "
        f"{len(inwin)}"
    )

    print(
        "lag using dateAdded at first observation:",
        dict(sorted(collections.Counter(lag_first).items())),
        "| negative:",
        int((lag_first < 0).sum()),
        "| within 1 day:",
        int((lag_first <= 1).sum()),
    )

    print(
        "lag using last dateAdded in first membership interval:",
        dict(sorted(collections.Counter(lag_last_interval).items())),
        "| negative:",
        int((lag_last_interval < 0).sum()),
        "| within 1 day:",
        int((lag_last_interval <= 1).sum()),
    )

    head = intervals[intervals.present_until.isna()].copy()
    head["year"] = head.date_added.str[:4].astype(int)

    head["old"] = (
        head.year
        - head.cve.str.split("-").str[1].astype(int)
    ) >= 2

    print(
        "\nCurrent entries by dateAdded year "
        "(old = CVE year at least 2 years before listing year):"
    )

    print(
        head.groupby("year")
        .agg(
            n=("cve", "size"),
            old_share=("old", "mean"),
        )
        .round(2)
        .to_string()
    )

    print(
        "largest single-day batches:",
        head.date_added.value_counts().head(5).to_dict(),
    )


if __name__ == "__main__":
    result = build()

    INTERIM.mkdir(parents=True, exist_ok=True)

    result["intervals"].to_parquet(
        INTERIM / "kev_intervals.parquet"
    )

    result["snapshots"].to_parquet(
        INTERIM / "kev_snapshots.parquet"
    )

    report(**result)
