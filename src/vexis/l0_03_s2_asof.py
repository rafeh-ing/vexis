"""L0_03 part 1: as-of state of NVD fields (CWE, CVSS, CPE) replayed from saved cveHistory responses."""
import json, re
import pandas as pd
from vexis.config import ROOT, RAW

TAB = ROOT / "reports" / "tables"

def field_of(t):
    if t == "CWE": return "CWE"
    if t == "CPE Configuration": return "CPE"
    if t and t.startswith("CVSS"): return t
    return None

def load(c):
    ev = []
    for x in json.load(open(RAW / "nvd_history" / f"{c}.json")):
        ch = x["change"]
        created = pd.Timestamp(ch["created"]).tz_localize("UTC")
        for d in ch.get("details", []):
            f = field_of(d.get("type"))
            if f is None:
                continue
            old, new = d.get("oldValue"), d.get("newValue")
            v = new if new is not None else old
            nist = ch.get("sourceIdentifier") == "nvd@nist.gov" or str(v).startswith("NIST ")
            src = "NIST" if nist else ch.get("sourceIdentifier")
            strip = lambda s: None if s is None else re.sub(r"^NIST ", "", s.replace("\r", ""))
            old, new = strip(old), strip(new)
            amb = (d["action"] == "Changed" and old is None) or d["action"] not in ("Added", "Removed", "Changed")
            if f == "CPE":
                amb = amb or len(re.findall(r"^\s*(?:OR|AND)\b", str(new or old), flags=re.M)) > 1
            ev.append(dict(created=created, field=f, src=src, action=d["action"], old=old, new=new, amb=amb))
    return ev

def replay(evs, T=None):
    state, seen, amb = set(), False, False
    for e in sorted(evs, key=lambda e: e["created"]):
        if T is not None and e["created"] >= T:
            break
        seen = True; amb = amb or e["amb"]
        if e["action"] in ("Removed", "Changed") and e["old"] is not None:
            state.discard(e["old"])
        if e["action"] in ("Added", "Changed") and e["new"] is not None:
            state.add(e["new"])
    return (state if seen else None), amb

def main():
    dates = pd.read_csv(ROOT / "docs" / "protocol" / "l0_03_dates.csv").dropna(subset=["obs_date"])
    rows = []
    for c, g in dates.groupby("cve"):
        ev = load(c)
        keys = sorted({(e["field"], e["src"]) for e in ev}, key=str)
        for od in g.obs_date:
            T = pd.Timestamp(od).tz_localize("UTC") + pd.Timedelta(days=1)
            for f, s in keys:
                ke = [e for e in ev if e["field"] == f and e["src"] == s]
                a, amb_a = replay(ke, T); t, amb_t = replay(ke)
                rows.append(dict(
                    cve=c,
                    obs_date=od,
                    field=f,
                    src=s,
                    known=a is not None,
                    n_asof=None if a is None else len(a),
                    n_today=len(t),
                    differs=(a != t),
                    ambiguous_asof=amb_a,
                    ambiguous_today=amb_t,
                    ambiguous=amb_a or amb_t,
                    asof="|".join(sorted(a)) if a else "",
                    today="|".join(sorted(t))
                ))
    out = pd.DataFrame(rows)
    TAB.mkdir(parents=True, exist_ok=True)
    out.to_csv(TAB / "L0_03_s2_asof.csv", index=False)
    out["cls"] = out.src.eq("NIST").map({True: "NIST", False: "other source"})
    print("pairs:", dates.shape[0], "| CVEs:", dates.cve.nunique(), "| key rows:", len(out))
    print(out.groupby(["field", "cls"]).agg(rows=("cve", "size"), known_at_t=("known", "sum"),
          differs_from_today=("differs", "sum"), ambiguous=("ambiguous", "sum")).to_string())
    nist = set(out[out.cls == "NIST"].cve)
    print("CVEs with no NIST event for any field:", sorted(set(dates.cve) - nist))

if __name__ == "__main__":
    main()
