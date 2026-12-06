"""L0_02 helper: the KEV catalogue as the public mirror knew it, rebuilt from git history.

Source: github.com/cisagov/kev-data, cloned to data/raw/kev/kev-data.
Knowledge time of an entry = UTC commit time of the first commit that contains it. That is an
UPPER BOUND on when CISA published it (the mirror can only be later than CISA, never earlier).
Corrupt commits are skipped and listed; they are never read as "the catalogue is empty".

Run:  python -m vexis.kev_history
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
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True)


def commits():
    """(sha, committer time in UTC) of every commit touching the JSON, oldest first."""
    rows = (l.split("\t") for l in _git("log", "--reverse", "--format=%H\t%cI", "--", FILE).splitlines())
    return [(sha, dt.datetime.fromisoformat(t).astimezone(dt.timezone.utc)) for sha, t in rows]


def build():
    """Replay every commit. Returns dict(snapshots, intervals, edits, field_edits)."""
    snaps, edits, intervals, open_, prev = [], [], [], {}, {}
    field_edits, schema_new = collections.Counter(), collections.Counter()
    for sha, t in commits():
        try:
            cat = json.loads(_git("show", f"{sha}:{FILE}"))
            cur = {v["cveID"]: v for v in cat["vulnerabilities"]}
        except (json.JSONDecodeError, KeyError, subprocess.CalledProcessError) as e:
            snaps.append(dict(sha=sha, commit_utc=t, ok=False, n=None, version=None, error=type(e).__name__))
            continue
        snaps.append(dict(sha=sha, commit_utc=t, ok=True, n=len(cur), version=cat.get("catalogVersion"), error=None))
        for c, v in cur.items():
            if c not in open_:                       # new entry, or re-added after a removal
                open_[c] = dict(cve=c, present_from=t, first_sha=sha,
                                date_added_first=v["dateAdded"], date_added=v["dateAdded"])
                continue
            for k, val in v.items():
                if k not in prev[c]:                 # field introduced by CISA after the entry was first seen
                    schema_new[k] += 1
                elif prev[c][k] != val:              # retroactive edit of an existing value
                    field_edits[k] += 1
            if v["dateAdded"] != open_[c]["date_added"]:
                edits.append(dict(cve=c, commit_utc=t, old=open_[c]["date_added"], new=v["dateAdded"]))
                open_[c]["date_added"] = v["dateAdded"]
        for c in [c for c in open_ if c not in cur]:  # removed from the catalogue
            intervals.append({**open_.pop(c), "present_until": t})
        prev = cur
    intervals += [{**o, "present_until": pd.NaT} for o in open_.values()]
    return dict(snapshots=pd.DataFrame(snaps), intervals=pd.DataFrame(intervals),
                edits=pd.DataFrame(edits), field_edits=field_edits, schema_new=schema_new)


def known_at(intervals, t):
    """CVE ids the mirror had published at instant t (tz-aware UTC datetime)."""
    if t < intervals.present_from.min():
        raise ValueError(f"no as-of KEV state before {intervals.present_from.min()}: git history starts there")
    live = (intervals.present_from <= t) & (intervals.present_until.isna() | (intervals.present_until > t))
    return set(intervals.loc[live, "cve"])


def report(snapshots, intervals, edits, field_edits, schema_new):
    ok = snapshots[snapshots.ok]
    print("mirror HEAD:", _git("rev-parse", "HEAD").strip(), "| catalogVersion:", ok.version.iloc[-1])
    print(f"history: {ok.commit_utc.iloc[0]:%Y-%m-%d %H:%M} -> {ok.commit_utc.iloc[-1]:%Y-%m-%d %H:%M} UTC")
    print(f"commits touching the JSON: {len(snapshots)} | parsed: {len(ok)} | corrupt: {(~snapshots.ok).sum()}")
    for _, r in snapshots[~snapshots.ok].iterrows():
        print("  corrupt:", r.sha[:10], r.commit_utc, r.error)
    print(f"entries: first snapshot {int(ok.n.iloc[0])}, last {int(ok.n.iloc[-1])}")
    print("dateAdded edited after first publication:", len(edits))
    if len(edits):
        print(edits.to_string(index=False))
    gone = intervals[intervals.present_until.notna()]
    back = set(gone.cve) & set(intervals[intervals.present_until.isna()].cve)
    print(f"removal events: {len(gone)} | removed and not re-added: {len(set(gone.cve) - back)}")
    print("attribute edits between consecutive snapshots:", dict(field_edits.most_common()))
    print("fields introduced after entries existed (schema drift):", dict(schema_new))

    first = intervals.sort_values("present_from").groupby("cve").first()
    start = pd.Timestamp(ok.commit_utc.iloc[0]).tz_localize(None).normalize()
    inwin = first[pd.to_datetime(first.date_added) > start]        # final (corrected) dateAdded
    pf = inwin.present_from.dt.tz_convert("UTC").dt.tz_localize(None).dt.normalize()
    lag = (pf - pd.to_datetime(inwin.date_added)).dt.days
    print(f"entries added inside the history window: {len(inwin)}")
    print("lag, first commit date - dateAdded (days):", dict(sorted(collections.Counter(lag).items())),
          "| negative (public before dateAdded):", int((lag < 0).sum()))

    head = intervals[intervals.present_until.isna()].copy()
    head["year"] = head.date_added.str[:4].astype(int)
    head["old"] = (head.year - head.cve.str.split("-").str[1].astype(int)) >= 2
    print("\nCurrent entries by dateAdded year (old = CVE year at least 2 years before listing year):")
    print(head.groupby("year").agg(n=("cve", "size"), old_share=("old", "mean")).round(2).to_string())
    print("largest single-day batches:", head.date_added.value_counts().head(5).to_dict())


if __name__ == "__main__":
    res = build()
    INTERIM.mkdir(parents=True, exist_ok=True)
    res["intervals"].to_parquet(INTERIM / "kev_intervals.parquet")
    res["snapshots"].to_parquet(INTERIM / "kev_snapshots.parquet")
    report(**res)
