from vexis.l0_03_s1_vs_s2 import s1_state
from vexis.l0_03_s1_vs_s2_v2 import norm

def test_norm_cwe_strips_source_prefix():
    assert norm("CWE", "VulDB CWE-255") == "CWE-255"
    assert norm("CWE", "CISA-ADP CWE-863") == "CWE-863"
    assert norm("CWE", "NVD-CWE-Other") == "NVD-CWE-Other"

def test_norm_cvss_strips_source_prefix_parentheses_and_version_tag():
    assert norm("CVSS V3.1", "Oracle AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert norm("CVSS V2", "VulDB (AV:N/AC:H/Au:N/C:P/I:N/A:N)") == "AV:N/AC:H/Au:N/C:P/I:N/A:N"
    assert norm("CVSS V4.0", "VulDB CVSS:4.0/AV:N/AC:L") == "AV:N/AC:L"

def test_norm_keeps_temporal_metrics_strict_result_is_pinned():
    full = "AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C"
    assert norm("CVSS V3.1", full) == full and norm("CVSS V3.1", full) != norm("CVSS V3.1", "AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H")

def test_norm_none():
    assert norm("CWE", None) is None

def test_s1_state_reads_cna_and_adp_containers_by_org():
    rec = {"containers": {
        "cna": {"providerMetadata": {"orgId": "ORG-CNA"},
                "metrics": [{"cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
                            {"other": {"type": "x"}}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-79", "lang": "en"}, {"description": "no id"}]}]},
        "adp": [{"providerMetadata": {"orgId": "ORG-ADP"},
                 "metrics": [{"cvssV4_0": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}},
                             {"cvssV9": {"version": "9.0", "vectorString": "ignored"}}]}]}}
    s = s1_state(rec)
    assert s[("CVSS V3.1", "ORG-CNA")] == {"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
    assert s[("CWE", "ORG-CNA")] == {"CWE-79"}
    assert s[("CVSS V4.0", "ORG-ADP")] == {"AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"}
    assert len(s) == 3

def test_s1_state_record_without_adp_or_metrics():
    assert s1_state({"containers": {"cna": {"providerMetadata": {"orgId": "O"}}}}) == {}
