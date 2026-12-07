"""L0_03 part 2: cvelistV5 state at T (S1) vs NVD cveHistory replay (S2), non-NIST sources."""
import json, re, requests
import pandas as pd
from vexis.config import ROOT, RAW
from vexis.l0_03_s2_asof import load, replay

TAB = ROOT / "reports" / "tables"
CACHE = RAW / "cvelist_records"; CACHE.mkdir(parents=True, exist_ok=True)
VER = {"2.0": "CVSS V2", "3.0": "CVSS V3", "3.1": "CVSS V3.1", "4.0": "CVSS V4.0"}

def record(c, sha):
    p = CACHE / f"{c}_{sha[:12]}.json"
    if not p.exists():
        y, n = c.split("-")[1:]
        r = requests.get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/{sha}/cves/{y}/{n[:-3]}xxx/{c}.json", timeout=90)
        r.raise_for_status(); p.write_bytes(r.content)
    return json.loads(p.read_bytes())

def s1_state(rec):
    out = {}
    cont = rec["containers"]
    for k in [cont["cna"]] + cont.get("adp", []):
        src = k.get("providerMetadata", {}).get("orgId")
        for m in k.get("metrics", []):
            for key, v in m.items():
                if key.startswith("cvssV") and v.get("version") in VER:
                    out.setdefault((VER[v["version"]], src), set()).add(re.sub(r"^CVSS:\d\.\d/", "", v["vectorString"]))
        for pt in k.get("problemTypes", []):
            for d in pt.get("descriptions", []):
                if d.get("cweId"):
                    out.setdefault(("CWE", src), set()).add(d["cweId"])
    return out

def main():
    dates = pd.read_csv(ROOT / "docs/protocol/l0_03_dates.csv").dropna(subset=["obs_date"])
    rows = []
    for c, g in dates.groupby("cve"):
        cm = sorted(json.load(open(RAW / "cvelist_history" / f"{c}_commits.json")), key=lambda x: x["date"])
        ev = load(c); fields = {"CWE", *VER.values()}
        s2keys = {(e["field"], e["src"]) for e in ev if e["src"] != "NIST" and e["field"] in fields}
        for od in g.obs_date:
            T = pd.Timestamp(od).tz_localize("UTC") + pd.Timedelta(days=1)
            ok = [x for x in cm if pd.Timestamp(x["date"]) < T]
            if not ok:
                rows.append(dict(cve=c, obs_date=od, key="", cls="S1 not available", commit="")); continue
            s1 = s1_state(record(c, ok[-1]["sha"]))
            for k in sorted(s2keys | set(s1), key=str):
                a, _ = replay([e for e in ev if (e["field"], e["src"]) == k], T)
                b = s1.get(k)
                cls = ("both unknown" if a is None and b is None else "S1_only" if a is None else
                       "S2_only" if b is None else "equal" if a == b else "different")
                rows.append(dict(cve=c, obs_date=od, key=str(k), cls=cls, commit=ok[-1]["date"],
                                 s1="|".join(sorted(b or [])), s2="|".join(sorted(a or []))))
    out = pd.DataFrame(rows); out.to_csv(TAB / "L0_03_s1_vs_s2.csv", index=False)
    print(out.cls.value_counts().to_string())
    pr = out[out.cls != "S1 not available"].groupby(["cve", "obs_date"]).cls.agg(set)
    conflict = pr.map(lambda s: bool(s & {"S2_only", "different"}))
    comparable = pr.map(lambda s: bool(s & {"equal", "S2_only", "different"}))
    print("pairs with S1 available:", len(pr), "| with a comparable key:", int(comparable.sum()),
          "| with a conflict:", int(conflict.sum()), "| of 60 pairs, S1 not available:", 60 - len(pr))
    print(out[out.cls.isin(["S2_only", "different"])].to_string(index=False))

if __name__ == "__main__":
    main()
