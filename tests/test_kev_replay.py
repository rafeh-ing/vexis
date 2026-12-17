"""KEV replay on a synthetic git repository: addition, corrupt commit, removal, re-addition, dateAdded correction."""
import json, os, subprocess
import pandas as pd
import pytest
import vexis.kev_history as kh

F = kh.FILE

def entry(cve, date_added):
    return {"cveID": cve, "dateAdded": date_added, "shortDescription": "x"}

def snap(*entries):
    return json.dumps({"catalogVersion": "t", "vulnerabilities": list(entries)})

@pytest.fixture
def repo(tmp_path, monkeypatch):
    r = tmp_path / "kev"
    r.mkdir()
    def git(*a, env=None):
        subprocess.run(["git", "-C", str(r), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                       check=True, capture_output=True, env={**os.environ, **(env or {})})
    git("init", "-q")
    def commit(when, text):
        (r / F).write_text(text)
        git("add", F)
        d = f"{when}+00:00"
        git("commit", "-q", "-m", when, env={"GIT_COMMITTER_DATE": d, "GIT_AUTHOR_DATE": d})
    A, B, C = "CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"
    commit("2025-02-01T10:00:00", snap(entry(A, "2025-01-30"), entry(B, "2025-01-31")))       # c1
    commit("2025-02-02T10:00:00", '{"catalogVersion": "t", "vulnerabilities": [')              # c2 corrupt
    commit("2025-02-03T10:00:00", snap(entry(A, "2025-01-30"), entry(B, "2025-01-31"), entry(C, "2025-02-03")))  # c3
    commit("2025-02-05T10:00:00", snap(entry(A, "2025-01-29"), entry(C, "2025-02-03")))        # c4 B removed, A corrected
    commit("2025-02-10T10:00:00", snap(entry(A, "2025-01-29"), entry(B, "2025-01-31"), entry(C, "2025-02-03")))  # c5 B back
    monkeypatch.setattr(kh, "REPO", r)
    return r

def t(s):
    return pd.Timestamp(s, tz="UTC")

def test_corrupt_commit_is_listed_and_skipped(repo):
    s = kh.build()["snapshots"]
    assert len(s) == 5 and list(s.ok) == [True, False, True, True, True]
    assert s.loc[1, "error"] == "JSONDecodeError"

def test_corrupt_commit_is_not_read_as_empty_catalogue(repo):
    iv = kh.build()["intervals"]
    assert kh.known_at(iv, t("2025-02-02T12:00:00")) == {"CVE-2025-0001", "CVE-2025-0002"}

def test_removal_and_readdition_make_two_intervals(repo):
    iv = kh.build()["intervals"]
    b = iv[iv.cve == "CVE-2025-0002"].sort_values("present_from")
    assert len(b) == 2
    assert b.iloc[0].present_until == t("2025-02-05T10:00:00")
    assert pd.isna(b.iloc[1].present_until)

def test_known_at_follows_the_history(repo):
    iv = kh.build()["intervals"]
    assert kh.known_at(iv, t("2025-02-04")) == {"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"}
    assert kh.known_at(iv, t("2025-02-06")) == {"CVE-2025-0001", "CVE-2025-0003"}
    assert kh.known_at(iv, t("2025-02-11")) == {"CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"}

def test_entry_is_unknown_before_its_first_commit(repo):
    iv = kh.build()["intervals"]
    assert "CVE-2025-0003" not in kh.known_at(iv, t("2025-02-02T12:00:00"))

def test_before_history_start_raises(repo):
    iv = kh.build()["intervals"]
    with pytest.raises(ValueError):
        kh.known_at(iv, t("2025-01-31T23:59:59"))

def test_dateadded_correction_is_recorded(repo):
    e = kh.build()["edits"]
    assert len(e) == 1
    r = e.iloc[0]
    assert (r.cve, r.old, r.new) == ("CVE-2025-0001", "2025-01-30", "2025-01-29")
