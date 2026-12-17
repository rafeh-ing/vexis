import csv, gzip, hashlib
import pytest
import vexis.verify_raw as v

FIELDS = ["source", "url", "fetched_at_utc", "path", "sha256", "bytes", "status", "note"]

def gz(text):
    return gzip.compress(text.encode())

@pytest.fixture
def raw(tmp_path, monkeypatch):
    (tmp_path / "epss").mkdir()
    monkeypatch.setattr(v, "RAW", tmp_path)
    monkeypatch.setattr(v, "MANIFEST", tmp_path / "MANIFEST.csv")
    return tmp_path

def add(raw, name, data, status="200", url=None, **over):
    p = raw / "epss" / name
    if data is not None:
        p.write_bytes(data)
    row = dict(source="epss", url=url or f"https://x/{name}", path=str(p), status=status,
               sha256=hashlib.sha256(data or b"").hexdigest(), bytes=len(data or b""))
    row.update(over)
    return row

def manifest(raw, rows):
    with (raw / "MANIFEST.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})

def run(capsys):
    with pytest.raises(SystemExit) as e:
        v.main()
    return e.value.code, capsys.readouterr().out

def test_clean_archive_passes(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", gz("cve,epss\nCVE-1,0.1\n"))])
    code, out = run(capsys)
    assert code == 0 and "0 problem(s)" in out

def test_flipped_bit_is_detected(raw, capsys):
    data = gz("cve,epss\n" + "CVE-1,0.1\n" * 200)
    row = add(raw, "epss_2024-01-01.csv.gz", data)
    b = bytearray(data); b[20] ^= 0x01
    (raw / "epss" / "epss_2024-01-01.csv.gz").write_bytes(bytes(b))
    manifest(raw, [row])
    code, out = run(capsys)
    assert code == 1 and "sha256 differs" in out

def test_truncated_file_is_detected(raw, capsys):
    data = gz("cve,epss\n" + "CVE-1,0.1\n" * 500)
    row = add(raw, "epss_2024-01-01.csv.gz", data)
    (raw / "epss" / "epss_2024-01-01.csv.gz").write_bytes(data[: len(data) // 2])
    manifest(raw, [row])
    code, out = run(capsys)
    assert code == 1 and "size differs" in out

def test_missing_file_is_detected(raw, capsys):
    row = add(raw, "epss_2024-01-01.csv.gz", gz("x"))
    (raw / "epss" / "epss_2024-01-01.csv.gz").unlink()
    manifest(raw, [row])
    code, out = run(capsys)
    assert code == 1 and "missing" in out

def test_file_on_disk_but_not_in_manifest_is_detected(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", gz("x"))])
    (raw / "epss" / "epss_2000-01-02.csv.gz").write_bytes(gz("y"))
    code, out = run(capsys)
    assert code == 1 and "on disk but not in manifest" in out

def test_not_a_gzip_file_with_matching_hash_is_detected(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", b"this is not gzip")])
    code, out = run(capsys)
    assert code == 1 and "gzip stream broken" in out

def test_truncated_gzip_with_matching_hash_is_detected(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", gz("cve,epss\n" + "CVE-1,0.1\n" * 500)[:-10])])
    code, out = run(capsys)
    assert code == 1 and "gzip stream broken" in out

def test_same_url_with_two_hashes_is_detected(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", gz("a"), url="https://x/same"),
                   add(raw, "epss_2024-01-02.csv.gz", gz("b"), url="https://x/same")])
    code, out = run(capsys)
    assert code == 1 and "two different hashes" in out

def test_unavailable_days_with_403_are_ignored_not_counted(raw, capsys):
    manifest(raw, [add(raw, "epss_2024-01-01.csv.gz", gz("x")),
                   add(raw, "epss_2024-12-01.csv.gz", None, status="403")])
    code, out = run(capsys)
    assert code == 0 and "1 manifest rows" in out
