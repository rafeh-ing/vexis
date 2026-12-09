# L0_05 feasibility matrix (written 2026-12-09; status: PROPOSED, pending supervisor validation)

Judged against docs/protocol/layer0_gate.md (criteria C1-C4, amendments included). The gate was not edited to fit these results.

| Signal | Verdict | Tier / scope | Evidence (committed files) | Reason |
|---|---|---|---|---|
| EPSS | PARTIAL | Tier A: file dates >= 2025-03-17 | reports/epss_archive_compare_report.txt, reports/epss_api_crosscheck_report.txt, reports/wayback_digest_report.txt, D-004 | C1-C4 hold from 2025-03-17. Before: 1169 files rewritten in March 2025 (timestamps are rewrite times). Tier B: 10 dates with pre-rewrite Wayback captures; 1 API miss in 59 pairs (CVE-2023-2350, 2023-06-27). |
| KEV | PARTIAL | As-of proven from 2025-01-27 (mirror history) | reports/kev_history_report.txt, reports/tables/L0_02_kev_*.csv, D-006 | C1-C3 hold in tier A. C4 open: no independent record of a past KEV state. Tier B rests on the assumption dateAdded ~ knowledge date (556/565 within 1 day). |
| NVD / CVE v5 | NOT ASSESSED (C4) | cvelistV5 history from 2023-03-28; NVD change history all dates | reports/l0_03_*.txt, reports/tables/L0_03_*.csv, docs/protocol/l0_03_protocol.md | C1 and C3 hold (31/31 CVE-fields within 1 day). C4: at most 41 of 59 required pairs; strict result 9 of 41 pairs in conflict (vector length only; post-hoc base metrics 0). Leakage shown: 19 rows known at t and changed since. Today's snapshot must not be used for past dates. |
| PoC dates | NOT ASSESSED | none | reports/l0_04_probe_report_v2.txt, reports/tables/L0_04_probe.csv | 6 of 20 CVEs present (0 of 10 non-KEV); C3 on 1 item; C4 untestable. First-commit dates are upper bounds. |

## Consequence for the first version of I2 (proposed)
- Uses EPSS and KEV. Tier A = observation days >= 2025-03-17 (D-006 amendment 12); tier B reported separately, never pooled.
- NVD fields only as-of (S2 events, S1 from 2023-03-28), never from today's snapshot.
- PoC dates excluded until a larger test (sample and protocol committed first) reaches GO or PARTIAL.
- Mentions, actors and product popularity are dropped from the first version (not reconstructible as-of).
