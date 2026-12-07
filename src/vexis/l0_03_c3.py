"""L0_03 C3: first-known date of a field, cvelistV5 (S1) vs NVD cveHistory (S2), non-NIST."""
import json
import pandas as pd
from vexis.config import ROOT, RAW
from vexis.l0_03_s2_asof import load
from vexis.l0_03_s1_vs_s2 import record, s1_state, VER

TAB = ROOT / "reports" / "tables"
FIELDS = ["CWE", *VER.values()]
sample = pd.read_csv(ROOT / "docs/protocol/l0_03_sample.csv").cve
rows, notm = [], []
for c in sample:
    cm = sorted(json.load(open(RAW / "cvelist_history" / f"{c}_commits.json")), key=lambda x: x["date"])
    first = pd.Timestamp(cm[0]["date"])
    if first.date() <= pd.Timestamp("2023-03-28").date():
        rows.append(dict(cve=c, field="", cls="not measurable (baseline)", s1_first="", s2_first="", lag_days=None)); continue
    ev = [e for e in load(c) if e["src"] != "NIST" and e["field"] in FIELDS]
    for f in FIELDS:
        s1f = None
        for x in cm:
            st = s1_state(record(c, x["sha"]))
            if any(ff == f and v for (ff, _), v in st.items()):
                s1f = pd.Timestamp(x["date"]); break
        s2e = [e["created"] for e in ev if e["field"] == f]
        s2f = min(s2e) if s2e else None
        if s1f is None and s2f is None: continue
        if s1f is None or s2f is None:
            rows.append(dict(cve=c, field=f, cls="single source", s1_first=s1f, s2_first=s2f, lag_days=None)); continue
        rows.append(dict(cve=c, field=f, cls="measured", s1_first=s1f, s2_first=s2f,
                         lag_days=round((s2f - s1f).total_seconds() / 86400, 2)))
out = pd.DataFrame(rows); out.to_csv(TAB / "L0_03_c3.csv", index=False)
print(out.cls.value_counts().to_string())
m = out[out.cls == "measured"]
if len(m):
    a = m.lag_days.abs()
    print("measured CVE-fields:", len(m), "| |lag|<=1d:", int((a <= 1).sum()), "(%.0f%%)" % (100 * (a <= 1).mean()), "| max |lag|:", a.max())
    print(m.to_string(index=False))
s2 = pd.read_csv(TAB / "L0_03_s2_asof.csv")
nist = set(s2[s2.src == "NIST"].cve)
print("CVEs with no NIST event:", sorted(set(sample) - nist))
cpe = s2[(s2.field == "CPE") & (s2.ambiguous)]
print("ambiguous CPE rows:", len(cpe), "| CVEs:", sorted(cpe.cve.unique()))
