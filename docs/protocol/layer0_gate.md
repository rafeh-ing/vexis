# Layer 0 gate

Fixed on 2026-12-06, before notebooks L0_02 to L0_05 are run. Criteria follow from the rules below, not from observed results.

## Parameters
- Observation clock: one UTC day (prediction at T = d+1 00:00 UTC).
- Shortest forecast horizon: H_min = 30 days.
- Timestamp error bound: e = 1 day. An error of e days moves at most e/H of the observation dates across a label window edge (3.3% at e = 1, 23% at e = 7).
- Hard cap on any timestamp error: 7 days (below 25% of H_min).
- Proportion threshold: 95%.
- Leakage sample: n = 59 independent (item, date) pairs, 0 mismatches. Zero failures in 59 gives a true failure rate below 5% at 95% confidence (0.95^59 = 0.0485).

## Criteria (all four must hold for GO)
- C1 Independent timestamp: every value has a knowledge time taken from an archived, dated or version-controlled source that is not today's snapshot of the same data.
- C2 Coverage: at least 95% of eligible CVE-days have the value reconstructible as-of. The rest are marked unknown and are never imputed from later data.
- C3 Timestamp error: at least 95% of items are within 1 day of their true publication time, and no item exceeds 7 days.
- C4 Leakage test: for 59 random (item, date) pairs the as-of value equals the value read from an independent reference of that date, with 0 mismatches. An assertion checks that no used record has knowledge time later than T.

## Outcome
- GO: C1 to C4 hold over the whole backtest period.
- PARTIAL: C1 to C4 hold over a sub-period only. The sub-period and its evidence tier are stated, and results are reported per tier.
- NO-GO: C1 or C4 fail everywhere. The signal is excluded from the first version of I2.

## Sources per signal
| Signal | C1 source | C4 independent reference |
|---|---|---|
| EPSS | archived daily files (file date, score_date header) | FIRST API with the date parameter |
| KEV | kev-data commit history from 2025-01-27; dateAdded before that | official CISA feed taken the same day; for 2022-2024 an independent archive or NVD change-history events |
| NVD / CVE v5 | cvelistV5 snapshot tags and commit history; NVD change-history events | the two sources against each other |
| PoC dates | first commit adding the exploit or template in the upstream git history | a second upstream history or the aggregator history |

## Transparency
- EPSS criteria were written after the EPSS results were seen.
- KEV criteria were written after the KEV history findings were known (history starts 2025-01-27, large 2022 backlog).

## Amendment 2026-12-06 (before the byte comparison is run)
- Reason: the FIRST API returned no record (total 0) for CVE-2021-44228 on four ordinary control dates (2022-07-13, 2022-07-15, 2024-11-30, 2024-12-02), so it cannot serve as the C4 reference for EPSS. The first cross-check script's sampled pairs failed for the same reason (no API record), not because of a content difference.
- New C4 reference for EPSS: byte equality of every local raw file with the copy held by the git archive RogoLabs/EPSS-History, which fetches from the same host. Files dated from 2026-01-30 were committed daily; older files were committed in bulk on 2026-01-30.
- Limit: for files dated up to 2025-03-16 the reference was fetched after the March 2025 rewrite, so equality shows stability, not pre-rewrite content. Those files stay in tier B.
- Pass: 0 byte differences among the dates present in both archives.

## Correction 2026-12-06 (after the API date scan; the first API cross-check had already been run when this was written)
- The FIRST API returns a record for CVE-2021-44228 on 2025-03-18, 2025-06-01, 2026-01-15, 2026-06-14, 2026-11-20 and 2026-12-04, and none on 2022-07-13, 2022-07-15, 2024-11-30 and 2024-12-02: its history starts between 2024-12-02 and 2025-03-18. The sentence above stating that the first cross-check's sampled pairs failed for lack of API records was written without the report in hand and is withdrawn; that report is evaluated on its own.
- C4 references for EPSS, all reported, none dropped after the fact: (1) RogoLabs/EPSS-History, byte equality of every file; (2) FIRST API, value equality for the dates it serves; (3) Internet Archive captures dated before 2025-03-14, payload-digest equality for the dates captured.
- Pass criterion unchanged: 0 differences.

## Finding 2026-12-07 (not an amendment: criteria unchanged)
- FIRST API cross-check, stratum B: 1 of 59 pairs had no API record (CVE-2023-2350, 2023-06-27). The API has records for this CVE on 2023-06-26 and 2023-06-28 with the same score (0.00051); the local file for 2023-06-27 holds 0.00051. This is a missing API record, not a value conflict. It is counted as a failure under the pass criterion (0 differences) and reported as such.

## Finding 2026-12-07 (second part; criteria unchanged)
- API gap is CVE-specific: on 2023-06-27 the FIRST API returns records for CVE-2021-44228 and CVE-2022-22965 but none for CVE-2023-2350. Still counted as a failure of the 59-pair test (stratum B), per the pass criterion.
- Wayback (host epss.cyentia.com; the empiricalsecurity.com listing was an outage page and was discarded): 14 captures dated before 2025-03-14 cover 10 distinct file dates (2022-04-27 to 2024-12-14). 13 captures, covering 9 dates, are byte-identical to the local files (SHA-1 digest). For 2023-11-28 the capture is truncated at 1,048,576 bytes (digest verified); those bytes equal the first 1,048,576 of the 1,383,581 local bytes (75.8%). The rest of that file has no pre-rewrite reference.
- Scope: 10 dates, not 59. Tier B stays tier B; it is no longer purely assumption-based for these dates.
- The 2022-04-27 capture was taken 2022-04-27 11:50 UTC and equals the local file: consistent with D-004 (file already existed on its own date).

## Result: EPSS row, 2026-12-07 (criteria unchanged; written after all EPSS tests above were run)
- Verdict: PARTIAL. Tier A = file dates >= 2025-03-17; tier B = earlier.
- Tier A: C1 holds (630/630 files with Last-Modified inside the file's own UTC day; independent daily commits in RogoLabs/EPSS-History from 2026-01-30; Last-Modified is mutable server metadata). C2 holds. C3 holds (latest publication 17.97 h UTC; the d+1 00:00 rule leaves >= 6 h). C4 holds (FIRST API: 0 mismatches in 59 pairs; byte comparison with the archive: 0 differences in 624 files of strata A1 and A2).
- Tier B: C1 fails (1169 files rewritten on 2025-03-14 and 2025-03-24). Partial evidence: 10 dates with pre-rewrite Wayback captures, 9 byte-identical and 1 verified on its first 1,048,576 bytes. C3 cannot be measured. C4: FIRST API 1 miss in 59 pairs (counted as a failure); archive equality shows stability only.
- Not yet measured: the 3-day first-availability probe (data/raw/epss_probe/first_seen.csv).

## L0_03 sample (fixed 2026-12-07, before any NVD or CVE List query)
- 20 CVEs drawn with seed 42 (docs/protocol/l0_03_sample.csv): KEV group from mirror HEAD 3e9ea62, non-KEV group from EPSS file 2026-12-03 minus KEV; strata by CVE-ID year (2022: 3+3, 2024: 3+4, 2025: 4+3). No selection on NVD fields. 3 dates per CVE give 60 pairs for the n = 59 leakage test (C4).

## Result: NVD / CVE v5 row, 2026-12-07 (criteria unchanged; amendments in docs/protocol/l0_03_protocol.md, several written after data was read)
- Verdict: PARTIAL.
- C1: holds for all tested values (S1 commit time or S2 event time). S1 exists only from 2023-03-28; before that only S2 (NVD-analysis fields: S2 only).
- C2: not measured at scale (20 CVEs). 2 CVEs have no NIST event; 12 CPE rows ambiguous (4 CVEs).
- C3: 31 of 31 measured non-NIST CVE-fields within 1 day (max 0.58 day). Only CVEs first committed after 2023-03-28 are measurable (14 of 20).
- C4: at most 41 of 60 pairs comparable (18 pairs predate S1), below the required 59. Strict: 9 of 41 pairs with a conflict, all vector-length differences; post-hoc base metrics: 0 conflicts. NVD-only fields have no second source.
- Leakage: the as-of value differs from today's value for CPE (22/46), NIST CWE (10/35), NIST CVSS V3.1 (9/36), CNA CVSS V3.1 (17/44): today's NVD snapshot must not be used for past dates.

## Correction 2026-12-07 (NVD / CVE v5 row, leakage counts)
- The leakage counts in the row committed in f8ac146 (CPE 22/46, NIST CWE 10/35, NIST CVSS V3.1 9/36, CNA CVSS V3.1 17/44) were wrong: the "differs" column also counted rows where the field was not yet known at t, and the count was put over the "known" denominator. The statement that every main field differs is withdrawn.
- Correct counts (reports/l0_03_leak_types.txt, 276 non-ambiguous rows). Known at t and changed since: CPE NIST 11/36, CVSS V2 NIST 3/12, CVSS V3.1 NIST 3/36, CVSS V3.1 other 1/44, CWE other 1/41, CWE NIST 0/35 (19 rows in total). Not yet known at t but present today: 54 rows. For non-NIST sources (26 of them) this is largely an S2 artefact (S2 has no initial state) and is not counted as leakage.
- The protocol's leakage check (as-of differs from today for at least one CVE-field) is met under both readings. Verdict unchanged: PARTIAL (C4 at most 41 pairs against 59).

## Result: PoC dates row, 2026-12-07 (criteria unchanged; protocol and amendments 1-3 in docs/protocol/l0_04_protocol.md, amendments 2-3 written after data was read)
- Verdict: PARTIAL, provisional. Only C1 is met. C2, C3 and C4 are not reached on this sample.
- C1: holds for all 7 present rows (committer date of the commit that adds the exact path; no author-controlled field used as a timestamp). Metasploit first run (771be60) had a --follow defect, corrected in 401c837.
- C2: 6 of 20 CVEs have at least one source (KEV 6 of 10, non-KEV 0 of 10). Entries removed from a source before HEAD are invisible.
- C3: measurable for Exploit-DB only (1 item, lag 1.0 day); Metasploit disclosure_date and nuclei have no publication date to compare with. The 95% criterion cannot be assessed.
- C4: not testable (6 CVEs present against 59 pairs needed). Not a failure, not a pass.
- First-commit dates are upper bounds on public availability (e.g. nuclei templates for CVE-2022-27924 and CVE-2024-57726 were added in 2025-2026).
- "Commit before KEV" count is not reported until the rows are listed.

## Addendum 2026-12-09 (PoC row: "commit before KEV")
- Rows listed (reports/tables/L0_04_probe.csv joined with mirror HEAD 3e9ea62): 2 of 7 CVE-source rows (2 of 6 CVEs) have a first commit before the KEV dateAdded: CVE-2022-0995 (Metasploit 2022-04-06, KEV 2026-08-26, catch-up listing) and CVE-2025-58360 (nuclei 2025-11-27, KEV 2025-12-11, 14 days). The other 5 rows are on the same day or later. Descriptive only, not a lead-time estimate (20 CVEs, 6 present).

## Addendum 2026-12-09 (EPSS row: first-availability probe)
- The 3-day probe (data/raw/epss_probe/probe.sh, started 2026-12-06) logged no row: first_seen.csv holds only its header and the process was no longer running on 2026-12-09. Cause unknown. The probe is not used as evidence. EPSS C3 rests on the HEAD-request Last-Modified times (630 files from 2025-03-17, max 17.97 h UTC), unchanged.

## Amendment 2026-12-09 (outcome label, written before the L0_05 matrix)
- New outcome NOT ASSESSED: a criterion could not be tested because the sample or the source history is too small (not a failure, not a pass). A signal with any NOT ASSESSED criterion cannot be GO. It is excluded from the first version of I2 unless a larger test, with its sample and protocol committed first, reaches GO or PARTIAL.
- GO, PARTIAL and NO-GO keep their definitions above. The matrix lists the reason per signal.
