"""L0_04: first-commit dates of exploit/PoC entries for the 20 L0_03 CVEs (Exploit-DB, Metasploit, nuclei)."""
import csv, io, json, subprocess
import pandas as pd
from vexis.config import ROOT, RAW

POC = RAW / "poc"
TAB = ROOT / "reports" / "tables"

def git(repo, *a):
    r = subprocess.run(["git", "-C", str(POC / repo), *a], capture_output=True, text=True)
    if r.returncode: raise RuntimeError(f"git {a[:2]} failed in {repo}: {r.stderr[:200]}")
    return r.stdout

def first_add(repo, path):
    lines = [l for l in git(repo, "log", "--follow", "--diff-filter=A", "--format=%H %cI", "--", path).splitlines() if l.strip()]
    if not lines: return None, None
    sha, iso = lines[-1].split()
    return sha, pd.Timestamp(iso).tz_convert("UTC")

def n_added(repo, sha):
    return len(git(repo, "show", "--diff-filter=A", "--name-only", "--format=", sha).split("\n")) - 1

sample = pd.read_csv(ROOT / "docs/protocol/l0_03_sample.csv")
kev = {v["cveID"]: pd.Timestamp(v["dateAdded"], tz="UTC") for v in json.load(open(RAW / "kev/kev-data/known_exploited_vulnerabilities.json"))["vulnerabilities"]}

# X1 Exploit-DB
txt = git("exploitdb", "show", "HEAD:files_exploits.csv")
rd = csv.DictReader(io.StringIO(txt))
assert {"file", "date_published", "codes"} <= set(rd.fieldnames), rd.fieldnames
x1 = {}
for r in rd:
    for c in (r["codes"] or "").split(";"):
        if c.startswith("CVE-"): x1.setdefault(c, []).append((r["file"], r["date_published"]))
# X2 Metasploit
meta = json.loads(git("metasploit", "show", "HEAD:db/modules_metadata_base.json"))
x2 = {}
for m in meta.values():
    assert {"references", "path"} <= set(m), list(m)[:10]
    for c in m["references"]:
        if str(c).startswith("CVE-"): x2.setdefault(c, []).append((m["path"].lstrip("/"), m.get("disclosure_date")))
# X3 nuclei
tree = git("nuclei", "ls-tree", "-r", "--name-only", "HEAD").splitlines()
x3 = {}
for p in tree:
    b = p.rsplit("/", 1)[-1]
    if b.startswith("CVE-") and b.endswith(".yaml"): x3.setdefault(b[:-5], []).append((p, None))

rows = []
for c, g in zip(sample.cve, sample.group):
    for src, repo, idx in (("X1 exploitdb", "exploitdb", x1), ("X2 metasploit", "metasploit", x2), ("X3 nuclei", "nuclei", x3)):
        items = idx.get(c, [])
        best = None
        for path, own in items:
            sha, t = first_add(repo, path)
            if t is not None and (best is None or t < best[1]): best = (sha, t, own, path)
        if best is None:
            rows.append(dict(cve=c, group=g, source=src, present=bool(items), n_items=len(items), first_commit="", bulk="", own_date="", lag_days=None, before_kev=None)); continue
        sha, t, own, path = best
        lag = None
        if own:
            try: lag = round((t - pd.Timestamp(own, tz="UTC")).total_seconds() / 86400, 1)
            except Exception: pass
        rows.append(dict(cve=c, group=g, source=src, present=True, n_items=len(items), first_commit=t.isoformat(),
                         bulk=n_added(repo, sha) > 500, own_date=own or "", lag_days=lag,
                         before_kev=(t < kev[c]) if c in kev else None, sha=sha[:10], path=path))
out = pd.DataFrame(rows); out.to_csv(TAB / "L0_04_probe.csv", index=False)
print(out.groupby("source").agg(present=("present", "sum"), with_commit=("first_commit", lambda s: int((s != "").sum())), bulk=("bulk", lambda s: int((s == True).sum()))).to_string())
anyp = out.groupby("cve").first_commit.apply(lambda s: bool((s != "").any()))
print("CVEs with at least one source:", int(anyp.sum()), "of", len(anyp), "| by group:", out.assign(a=out.cve.map(anyp)).drop_duplicates("cve").groupby("group").a.sum().to_dict())
m = out[out.lag_days.notna()]
print("C3 measurable items:", len(m), "| |lag|<=1d:", int((m.lag_days.abs() <= 1).sum()), "| max |lag|:", m.lag_days.abs().max() if len(m) else None)
print(m[["cve", "source", "first_commit", "own_date", "lag_days", "bulk"]].to_string(index=False))
k = out[out.before_kev.notna()]
print("KEV CVEs with a commit date: ", len(k), "| commit before KEV dateAdded:", int(k.before_kev.sum()))
print(out[out.bulk == True][["cve", "source", "first_commit", "sha"]].to_string(index=False))
