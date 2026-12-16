"""B3: re-download S1 commit lists and S2 histories of the 20 sample CVEs; compare with the 2026-12-07 manifest."""
import csv, hashlib, json, time, datetime as dt
import requests, pandas as pd

def get(url, **kw):
    for k in range(6):
        try:
            r = requests.get(url, timeout=180, **kw)
            if r.status_code in (429, 500, 502, 503, 504):
                raise requests.RequestException(f"HTTP {r.status_code}")
            r.raise_for_status()
            return r
        except requests.RequestException as e:
            print("retry", k + 1, type(e).__name__, str(e)[:80], flush=True)
            time.sleep(15 * (k + 1))
    raise SystemExit("giving up: network unavailable, rerun later")
from vexis.config import ROOT, RAW

env = dict(l.strip().split("=", 1) for l in open(ROOT / ".env") if "=" in l)
nh, gh = {"apiKey": env["NVD_API_KEY"]}, {"Authorization": f"Bearer {env['GITHUB_TOKEN']}"}
(RAW / "nvd_history").mkdir(parents=True, exist_ok=True); (RAW / "cvelist_history").mkdir(exist_ok=True)
old = pd.read_csv(ROOT / "docs/data/l0_03_manifest_2026-12-07.csv").set_index(["source", "cve"])
out = []
for c in pd.read_csv(ROOT / "docs/protocol/l0_03_sample.csv").cve:
    print(c, flush=True)
    ch, i = [], 0
    while True:
        r = get("https://services.nvd.nist.gov/rest/json/cvehistory/2.0", params={"cveId": c, "startIndex": i}, headers=nh)
        j = r.json(); ch += j["cveChanges"]; i += j["resultsPerPage"]; time.sleep(0.7)
        if i >= j["totalResults"]: break
    y, n = c.split("-")[1:]
    url, params, cm = "https://api.github.com/repos/CVEProject/cvelistV5/commits", {"path": f"cves/{y}/{n[:-3]}xxx/{c}.json", "per_page": 100}, []
    while url:
        r = get(url, params=params, headers=gh)
        cm += [{"sha": x["sha"], "date": x["commit"]["committer"]["date"]} for x in r.json()]
        url, params = r.links.get("next", {}).get("url"), None
    for src, obj, path in (("nvd_cvehistory", ch, RAW / "nvd_history" / f"{c}.json"), ("cvelist_commits", cm, RAW / "cvelist_history" / f"{c}_commits.json")):
        b = json.dumps(obj, sort_keys=True).encode(); path.write_bytes(b)
        o = old.loc[(src, c)]
        out.append(dict(source=src, cve=c, items_old=int(o["items"]), items_new=len(obj),
                        same_hash=hashlib.sha256(b).hexdigest() == o["sha256"]))
d = pd.DataFrame(out); d.to_csv(ROOT / "reports/tables/L0_03_redownload_compare.csv", index=False)
print(d.groupby("source").agg(files=("cve", "size"), identical=("same_hash", "sum"), more_items=("items_new", lambda s: 0)).to_string())
print(d[~d.same_hash].to_string(index=False))
