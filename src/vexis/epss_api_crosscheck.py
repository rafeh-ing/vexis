"""C4 test for EPSS: 59 random (date, CVE) pairs per stratum, local file vs the FIRST API (date parameter).

Strata by file date:
  B = 2022-01-01 .. 2025-03-16  (server timestamps are rewrite times, not publication times)
  A = 2025-03-17 .. 2026-12-03  (server Last-Modified = publication time)
Pass = 0 mismatches in each stratum. The tolerance covers the 5-decimal rounding of the files.
Limit: it detects differences between the bulk-file archive and the API; a change applied to both is invisible.

Run:  python -m vexis.epss_api_crosscheck
"""
import gzip
import random
import time

import pandas as pd
import requests

from vexis.config import RAW, ROOT, SEED

API = "https://api.first.org/data/v1/epss"
N, TOL = 59, 6e-6
STRATA = {"B_2022-01-01_to_2025-03-16": ("2022-01-01", "2025-03-16"),
          "A_2025-03-17_on": ("2025-03-17", "2026-12-03")}


def scores(path):
    with gzip.open(path, "rt") as g:
        skip = 1 if g.readline().startswith("#") else 0   # v1 files have no '#' header line
    return pd.read_csv(path, skiprows=skip, usecols=["cve", "epss"])


def lookup(cve, day):
    r = requests.get(API, params={"cve": cve, "date": day}, timeout=60)
    r.raise_for_status()
    data = r.json().get("data", [])
    if not data or str(data[0].get("date", ""))[:10] != day:
        return None                                   # API has no record for exactly that day
    return float(data[0]["epss"])


def main():
    rng = random.Random(SEED)
    files = sorted((RAW / "epss").glob("epss_*.csv.gz"))
    rows = []
    for name, (lo, hi) in STRATA.items():
        pool = [p for p in files if lo <= p.name[5:15] <= hi]
        for p in rng.sample(pool, N):
            day = p.name[5:15]
            row = scores(p).sample(1, random_state=rng.randrange(10**6)).iloc[0]
            cve, local = row["cve"], float(row["epss"])
            api = lookup(cve, day)
            rows.append(dict(stratum=name, day=day, cve=cve, local=local, api=api,
                             match=api is not None and abs(api - local) <= TOL))
            time.sleep(1.0)
    out = pd.DataFrame(rows)
    print(out.groupby("stratum").agg(n=("match", "size"), mismatches=("match", lambda s: int((~s).sum()))).to_string())
    bad = out[~out.match]
    print("\nmismatches / days without API record:" if len(bad) else "\nno mismatch")
    if len(bad):
        print(bad.to_string(index=False))
    (ROOT / "reports" / "tables").mkdir(parents=True, exist_ok=True)
    out.to_csv(ROOT / "reports" / "tables" / "L0_01_epss_api_crosscheck.csv", index=False)


if __name__ == "__main__":
    main()
