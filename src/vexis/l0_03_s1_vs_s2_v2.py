"""L0_03 part 2 (v2, amendment 5): pooled, normalized comparison of cvelistV5 (S1) and NVD cveHistory (S2), non-NIST."""
import json, re
import pandas as pd
from vexis.config import ROOT, RAW
from vexis.l0_03_s2_asof import load, replay
from vexis.l0_03_s1_vs_s2 import record, s1_state, VER

TAB = ROOT / "reports" / "tables"
FIELDS = ["CWE", *VER.values()]

def norm(field, v):
    if v is None: return None
    if field == "CWE":
        m = re.search(r"(NVD-CWE-[A-Za-z-]+|CWE-\d+)", v); return m.group(1) if m else v
    m = re.search(r"((?:CVSS:\d\.\d/)?AV:[^\s)]*)", v)
    return re.sub(r"^CVSS:\d\.\d/", "", m.group(1)) if m else v

def main():
    dates = pd.read_csv(ROOT / "docs/protocol/l0_03_dates.csv").dropna(subset=["obs_date"])
    rows = []
    for c, g in dates.groupby("cve"):
        cm = sorted(json.load(open(RAW / "cvelist_history" / f"{c}_commits.json")), key=lambda x: x["date"])
        ev = [e for e in load(c) if e["src"] != "NIST" and e["field"] in FIELDS]
        for e in ev:
            e["old"], e["new"] = norm(e["field"], e["old"]), norm(e["field"], e["new"])
        for od in g.obs_date:
            T = pd.Timestamp(od).tz_localize("UTC") + pd.Timedelta(days=1)
            ok = [x for x in cm if pd.Timestamp(x["date"]) < T]
            if not ok:
                rows.append(dict(cve=c, obs_date=od, field="", cls="S1 not available")); continue
            s1 = s1_state(record(c, ok[-1]["sha"]))
            for f in FIELDS:
                b = set().union(*[v for (ff, _), v in s1.items() if ff == f]) if any(ff == f for ff, _ in s1) else set()
                evf = [e for e in ev if e["field"] == f]
                known = any(e["created"] < T for e in evf)
                a = set()
                for src in {e["src"] for e in evf}:
                    st, _ = replay([e for e in evf if e["src"] == src], T)
                    a |= (st or set())
                if not a and not b: cls = "both empty"
                elif a == b: cls = "equal"
                elif b and not known: cls = "S1_only expected"
                elif b and not a: cls = "S1_only after S2 events"
                elif a and not b: cls = "S2_only"
                else: cls = "different"
                rows.append(dict(cve=c, obs_date=od, field=f, cls=cls, commit=ok[-1]["date"],
                                 s1="|".join(sorted(b)), s2="|".join(sorted(a))))
    out = pd.DataFrame(rows); out.to_csv(TAB / "L0_03_s1_vs_s2_v2.csv", index=False)
    print(out.cls.value_counts().to_string())
    pr = out[out.cls != "S1 not available"].groupby(["cve", "obs_date"]).cls.agg(set)
    bad = {"S2_only", "different", "S1_only after S2 events"}
    comparable = pr.map(lambda s: bool(s - {"both empty"}))
    conflict = pr.map(lambda s: bool(s & bad))
    print("pairs with S1 available:", len(pr), "| comparable:", int(comparable.sum()),
          "| with a conflict:", int(conflict.sum()), "| S1 not available:", 60 - len(pr))
    print(out[out.cls.isin(bad)].to_string(index=False))

if __name__ == "__main__":
    main()
