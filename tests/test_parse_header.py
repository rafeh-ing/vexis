from vexis.epss_inventory import parse_header, NO_HEADER

def test_v1_no_header():
    assert parse_header("cve,epss,percentile") == (NO_HEADER, None)

def test_v2_header():
    h = "#model_version:v2023.03.01,score_date:2024-01-01T00:00:00+0000"
    assert parse_header(h) == ("v2023.03.01", "2024-01-01T00:00:00+0000")
