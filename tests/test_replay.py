import json
import pandas as pd
import vexis.l0_03_s2_asof as m

def ev(t, action, old=None, new=None, amb=False):
    return dict(created=pd.Timestamp(t, tz="UTC"), field="CWE", src="NIST",
                action=action, old=old, new=new, amb=amb)

T = pd.Timestamp("2025-01-02T00:00:00", tz="UTC")

def test_before_first_event_is_unknown_not_empty():
    state, _ = m.replay([ev("2025-03-01", "Added", new="CWE-79")], T)
    assert state is None

def test_added_then_removed_is_empty_set():
    evs = [ev("2024-12-01", "Added", new="CWE-79"), ev("2024-12-05", "Removed", old="CWE-79")]
    state, _ = m.replay(evs, T)
    assert state == set()

def test_changed_replaces_value():
    evs = [ev("2024-12-01", "Added", new="CWE-79"), ev("2024-12-05", "Changed", old="CWE-79", new="CWE-89")]
    assert m.replay(evs, T)[0] == {"CWE-89"}

def test_event_exactly_at_cutoff_is_excluded():
    assert m.replay([ev("2025-01-02T00:00:00", "Added", new="CWE-79")], T)[0] is None

def test_event_one_second_before_cutoff_is_included():
    assert m.replay([ev("2025-01-01T23:59:59", "Added", new="CWE-79")], T)[0] == {"CWE-79"}

def test_future_event_never_leaks_into_past_state():
    evs = [ev("2024-12-01", "Added", new="CWE-79"), ev("2025-06-01", "Changed", old="CWE-79", new="CWE-89")]
    assert m.replay(evs, T)[0] == {"CWE-79"}
    assert m.replay(evs, None)[0] == {"CWE-89"}      # "today" applies everything

def test_input_order_does_not_matter():
    evs = [ev("2024-12-05", "Removed", old="CWE-79"), ev("2024-12-01", "Added", new="CWE-79")]
    assert m.replay(evs, T)[0] == set()

def test_load_normalises_source_prefix_and_carriage_returns(tmp_path, monkeypatch):
    (tmp_path / "nvd_history").mkdir()
    data = [{"change": {"created": "2024-01-01T10:00:00.000", "sourceIdentifier": "nvd@nist.gov",
             "details": [{"action": "Added", "type": "CWE", "newValue": "NIST CWE-79\r"},
                         {"action": "Added", "type": "CPE Configuration", "newValue": "OR\r\n     *cpe:a\r\n"}]}}]
    (tmp_path / "nvd_history" / "CVE-2024-0001.json").write_text(json.dumps(data))
    monkeypatch.setattr(m, "RAW", tmp_path)
    out = m.load("CVE-2024-0001")
    assert {e["field"] for e in out} == {"CWE", "CPE"}
    assert all(e["src"] == "NIST" for e in out)
    assert out[0]["new"] == "CWE-79"
    assert all("\r" not in (e["new"] or "") for e in out)
    assert out[0]["created"] == pd.Timestamp("2024-01-01T10:00:00", tz="UTC")
