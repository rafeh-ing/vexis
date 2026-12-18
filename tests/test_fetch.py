import csv, gzip, hashlib, datetime as dt
import pytest
import requests
from vexis.ingest import epss as ep

D = dt.date(2024, 1, 1)
HDR = "#model_version:v2023.03.01,score_date:2024-01-01T00:00:00+0000"

class Resp:
    def __init__(self, status, content=b""):
        self.status_code, self.content = status, content

def body():
    return gzip.compress(f"{HDR}\ncve,epss,percentile\nCVE-2024-0001,0.1,0.5\n".encode())

@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(ep, "OUT", tmp_path / "epss")
    monkeypatch.setattr(ep, "MANIFEST", tmp_path / "MANIFEST.csv")
    return tmp_path

def rows(env):
    return list(csv.DictReader((env / "MANIFEST.csv").open()))

def patch_get(monkeypatch, fn):
    monkeypatch.setattr(ep.requests, "get", fn)

def test_200_writes_file_and_manifest_row(env, monkeypatch):
    data, seen = body(), []
    patch_get(monkeypatch, lambda url, timeout=None: (seen.append(url), Resp(200, data))[1])
    assert ep.fetch(D) == "ok"
    assert seen[0].endswith("epss_scores-2024-01-01.csv.gz")
    assert (env / "epss" / "epss_2024-01-01.csv.gz").read_bytes() == data
    r = rows(env)
    assert len(r) == 1 and r[0]["status"] == "200"
    assert r[0]["sha256"] == hashlib.sha256(data).hexdigest() and int(r[0]["bytes"]) == len(data)
    assert r[0]["note"] == HDR

def test_second_call_is_skipped_and_adds_no_row(env, monkeypatch):
    patch_get(monkeypatch, lambda url, timeout=None: Resp(200, body()))
    ep.fetch(D)
    patch_get(monkeypatch, lambda url, timeout=None: pytest.fail("must not download again"))
    assert ep.fetch(D) == "skipped"
    assert len(rows(env)) == 1

def test_existing_file_is_never_overwritten(env, monkeypatch):
    (env / "epss").mkdir()
    p = env / "epss" / "epss_2024-01-01.csv.gz"
    p.write_bytes(b"old")
    patch_get(monkeypatch, lambda url, timeout=None: Resp(200, body()))
    assert ep.fetch(D) == "skipped"
    assert p.read_bytes() == b"old" and not (env / "MANIFEST.csv").exists()

def test_403_creates_no_file_and_is_logged(env, monkeypatch):
    patch_get(monkeypatch, lambda url, timeout=None: Resp(403))
    assert ep.fetch(D) == "403"
    assert not (env / "epss" / "epss_2024-01-01.csv.gz").exists()
    r = rows(env)
    assert len(r) == 1 and r[0]["status"] == "403" and r[0]["sha256"] == ""

def test_network_error_creates_no_file_and_is_logged(env, monkeypatch):
    def boom(url, timeout=None):
        raise requests.ConnectionError("down")
    patch_get(monkeypatch, boom)
    assert ep.fetch(D) == "error"
    assert not (env / "epss" / "epss_2024-01-01.csv.gz").exists()
    assert rows(env)[0]["status"] == "error"
