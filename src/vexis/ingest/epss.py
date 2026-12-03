"""EPSS daily bulk downloader. Raw files are immutable and hashed."""
import argparse
import csv
import datetime as dt
import gzip
import hashlib
import time

import requests

from vexis.config import RAW

OUT = RAW / "epss"
MANIFEST = RAW / "MANIFEST.csv"
BASE = "https://epss.empiricalsecurity.com/epss_scores-{d}.csv.gz"
FIELDS = ["source", "url", "fetched_at_utc", "path", "sha256", "bytes", "status", "note"]


def log(row):
    new = not MANIFEST.exists()
    with MANIFEST.open("a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(FIELDS)
        w.writerow(row)


def fetch(day):
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"epss_{day.isoformat()}.csv.gz"
    if path.exists():
        return "skipped"  # never overwrite raw data
    url = BASE.format(d=day.isoformat())
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        r = requests.get(url, timeout=60)
    except requests.RequestException as e:
        log(["epss", url, now, "", "", 0, "error", str(e)])
        return "error"
    if r.status_code != 200:
        log(["epss", url, now, "", "", 0, r.status_code, "not available"])
        return str(r.status_code)
    path.write_bytes(r.content)
    sha = hashlib.sha256(r.content).hexdigest()
    with gzip.open(path, "rt") as g:
        header = g.readline().strip()  # first line names the model version
    log(["epss", url, now, str(path), sha, len(r.content), 200, header])
    return "ok"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--start", required=True, type=dt.date.fromisoformat)
    p.add_argument("--end", required=True, type=dt.date.fromisoformat)
    p.add_argument("--sleep", type=float, default=0.5)
    a = p.parse_args()
    day = a.start
    while day <= a.end:
        print(day, fetch(day))
        time.sleep(a.sleep)
        day += dt.timedelta(days=1)


if __name__ == "__main__":
    main()
