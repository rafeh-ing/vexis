"""Re-verify every raw EPSS file against data/raw/MANIFEST.csv (Layer 0 integrity gate).

Checks: the file exists; SHA-256 and size equal the manifest; the WHOLE gzip stream decompresses
(not only the first line); no file on disk is missing from the manifest; no URL was ever stored
with two different hashes. Exit code 1 on any problem, so it can run in `make verify` and in CI.

Run:  python -m vexis.verify_raw
"""
import csv
import gzip
import hashlib
import sys
from collections import defaultdict
from pathlib import Path

from vexis.config import RAW

MANIFEST = RAW / "MANIFEST.csv"


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def locate(path_str):
    """The manifest stores absolute paths; fall back to RAW/epss/<name> if the repo was moved."""
    p = Path(path_str)
    return p if p.exists() else RAW / "epss" / p.name


def main():
    with MANIFEST.open(newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["status"] == "200"]
    problems, listed, hashes = [], set(), defaultdict(set)
    for r in rows:
        p = locate(r["path"])
        listed.add(p.name)
        hashes[r["url"]].add(r["sha256"])
        if not p.exists():
            problems.append(("missing", p.name))
            continue
        if p.stat().st_size != int(r["bytes"]):
            problems.append(("size differs from manifest", p.name))
        if sha256(p) != r["sha256"]:
            problems.append(("sha256 differs from manifest", p.name))
            continue
        try:
            with gzip.open(p, "rb") as g:
                while g.read(1 << 20):
                    pass
        except (OSError, EOFError):
            problems.append(("gzip stream broken", p.name))
    for p in sorted((RAW / "epss").glob("epss_*.csv.gz")):
        if p.name not in listed:
            problems.append(("on disk but not in manifest", p.name))
    problems += [("two different hashes for one URL", u) for u, s in hashes.items() if len(s) > 1]
    print(f"{len(rows)} manifest rows with status 200 | {len(problems)} problem(s)")
    for kind, name in problems[:50]:
        print(f"  {kind}: {name}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
