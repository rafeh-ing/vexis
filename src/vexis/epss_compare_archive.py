"""C4 for EPSS: byte equality of every local raw file against the RogoLabs/EPSS-History archive.

No file is downloaded: a blobless clone in data/raw/ext/EPSS-History lists the git blob id of every file,
and the blob id of a local file is sha1("blob <size>" + NUL + bytes). Equal ids = identical bytes.

Strata (by file date):
  B  <= 2025-03-16            rewritten on the server in March 2025; reference fetched in bulk on 2026-01-30
                              -> equality shows stability, not pre-rewrite content
  A1 2025-03-17 .. 2026-01-29 genuine publication times; reference fetched in bulk on 2026-01-30
  A2 >= 2026-01-30            reference committed daily by the archive (independent, contemporaneous copy)

Run:  python -m vexis.epss_compare_archive
"""
import hashlib
import re
import subprocess

import pandas as pd

from vexis.config import RAW, ROOT

REPO = RAW / "ext" / "EPSS-History"
PAT = re.compile(r"epss_scores-(\d{4}-\d{2}-\d{2})\.csv\.gz$")


def blob_id(path):
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def remote_ids():
    out = subprocess.check_output(["git", "-C", str(REPO), "ls-tree", "-r", "HEAD", "data"], text=True)
    ids = {}
    for line in out.splitlines():
        meta, path = line.split("\t")
        m = PAT.search(path)
        if m:
            ids[m.group(1)] = meta.split()[2]
    return ids


def stratum(day):
    if day <= "2025-03-16":
        return "B"
    return "A1" if day <= "2026-01-29" else "A2"


def main():
    remote = remote_ids()
    rows = []
    for p in sorted((RAW / "epss").glob("epss_*.csv.gz")):
        day = p.name[5:15]
        rows.append(dict(day=day, stratum=stratum(day), in_remote=day in remote,
                         identical=day in remote and blob_id(p) == remote[day]))
    df = pd.DataFrame(rows)
    print(df.groupby("stratum").agg(local=("day", "size"), in_remote=("in_remote", "sum"),
                                    identical=("identical", "sum")).to_string())
    diff = df[df.in_remote & ~df.identical]
    print("\nPRESENT IN BOTH BUT DIFFERENT:", diff.day.tolist() if len(diff) else "none")
    print("local files the archive does not have:", df[~df.in_remote].day.tolist())
    lo, hi = df.day.min(), df.day.max()
    local = set(df.day)
    print("archive files inside our date range that we do not have:",
          sorted(d for d in remote if lo <= d <= hi and d not in local))
    (ROOT / "reports" / "tables").mkdir(parents=True, exist_ok=True)
    df.to_csv(ROOT / "reports" / "tables" / "L0_01_epss_archive_compare.csv", index=False)


if __name__ == "__main__":
    main()
