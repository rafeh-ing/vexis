# L0_03 protocol: NVD / CVE List v5 as-of probe (fixed 2026-12-07, before any field history was read)

## Sample
docs/protocol/l0_03_sample.csv (20 CVEs, seed 42, committed in eb9a148).

## Observation dates (3 per CVE, 60 pairs)
- P = datePublished of the CVE record (CVE Services). P is read first and alone. It is a CNA-controlled field, used only to place the dates, never as a tested value.
- Candidate offsets in order: P+7, P+30, P+90, P+180, P+365 days. Take the first three that are <= 2026-12-02. If fewer than three exist, the CVE contributes fewer pairs and the shortfall is reported.
- The dates table is committed before any CVSS, CWE or CPE history is read.

## Fields
CVSS (vector and base score, per metric version present), CWE list, CPE configuration (NVD). For each (CVE, date t, field) the as-of value is the value from the latest change event or commit with knowledge time <= t.

## Sources
- S1: CVE List v5 git history (cvelistV5): commit history of the record file.
- S2: NVD change-history API (cveChangeHistory), events with created timestamps.
- Knowledge time = commit time (S1) or event created time (S2), never a field inside the record.

## Pass criteria (read against the gate, C1 to C4)
- C1: every tested value has an S1 or S2 knowledge time.
- C3: first-known date of a field from S1 and from S2 differ by <= 1 day for at least 95% of CVE-fields, and by <= 7 days for all.
- C4: as-of value from S1 equals as-of value from S2 for all pairs where both exist (0 mismatches). "Field not yet known at t" is a valid as-of result, not a failure, if both sources agree.
- Leak check: the as-of value at t differs from today's value for at least one CVE-field (otherwise the probe shows nothing about leakage). The count is reported.
- Not counted as pass: a CVE absent in S1 or S2, or a field only available from today's snapshot. These are reported as coverage gaps.

## Not done
No CVE is replaced after the data is seen. CVEs that are rejected or missing stay in the table as gaps.

## Amendment 2026-12-07 (before any field history of the 20 sample CVEs was read)
Basis: format checks on CVE-2021-44228 and CVE-2022-22965 (not in the sample).
- S1 for CVE-2022-22965 has 10 commits; the oldest is 2023-03-28 and holds only a CNA container. S1 gives no as-of state before 2023-03-28, and that commit is a floor, not a publication time.
- S2 shows no creation event; oldValue is present in 101 of 237 details. S2 `created` has no time zone and is treated as UTC (unverified).
- NVD-analysis fields exist only in S2.
Changes:
- C4 (S1 vs S2) applies only to pairs with t >= 2023-03-28 and to fields present in both sources. The number of such pairs is reported (at most 42 of 60; the 18 pairs of the six 2022 CVEs are excluded).
- Pairs and fields without a second source get C1 only. They are reported as "single source", not as passed C4.
- NVD/CVE v5 is GO only if C4 holds for all fields on at least 59 pairs. Otherwise it is PARTIAL, stated per field and period.
- The S2 replay method (how the as-of value is derived) is fixed in a second dated amendment, after the CVSS/CWE/CPE detail format is seen on CVE-2021-44228 and before the sample is queried.
- The sample is unchanged.

## Amendment 2026-12-07 (2, replay rule; format observed on CVE-2021-44228 only, before any sample query)
- Key = (field type, source). Source = "NIST" if newValue/oldValue starts with "NIST " (NVD analysis), otherwise the event's sourceIdentifier. Fields: CWE, CVSS V2, CVSS V3.x, CPE Configuration.
- As-of value at t for a key = newValue of the latest event with created <= t (created read as UTC); action Removed gives "none"; before the first event of the key the value is "not yet known".
- Events sharing one created timestamp for one key are applied together. A CPE Configuration event with more than one node, or a Changed action without oldValue, is flagged "ambiguous" and counted, not resolved by guessing.
- S2 gives no state before its first event, so CNA-supplied fields are not reconstructed from S2 alone; they need S1 (only from 2023-03-28).
- Leakage reference: today's value. For each key, the count of pairs where the as-of value differs from today's value is reported.
- Raw responses of S1 (commit lists) and S2 are saved under data/raw/ with SHA-256 before any analysis.

## Amendment 2026-12-07 (3, set semantics; written after the S1/S2 raw histories were downloaded and hashed, before any as-of value was computed)
- The as-of state of a key (field, source) is a set of values, built by applying events in created order: Added adds newValue, Removed removes oldValue, Changed removes oldValue and adds newValue. This replaces "newValue of the latest event" of amendment 2.
- Cut-off: T = (d+1) 00:00 UTC (D-006 clock); events with created < T are applied. Before the first event of a key the state is "not yet known". A key that never appears in S2 has no NVD value ever recorded.
- Source = "NIST" if the event's sourceIdentifier is nvd@nist.gov or the value starts with "NIST ", else the event's sourceIdentifier. The "NIST " prefix is stripped before comparing.
- "Today" = state after replaying all S2 events (not a separate NVD snapshot).
- Ambiguous: Changed without oldValue, unknown action, or a CPE value with more than one operator line. Counted, not resolved.

## Amendment 2026-12-07 (4, S1 vs S2 comparison; written before any S1 record was read)
- Scope: pairs with T = (d+1) 00:00 UTC >= date of the first cvelistV5 commit of that CVE; others are "S1 not available".
- S1 state at T = record at the latest commit with commit date < T. Sources are containers keyed by providerMetadata.orgId (cna and adp). Fields compared: CWE (cweId set) and CVSS vectors (prefix "CVSS:x.y/" stripped); version mapping 2.0 -> "CVSS V2", 3.1 -> "CVSS V3.1", 4.0 -> "CVSS V4.0", 3.0 -> "CVSS V3". Other types are not compared.
- S2 side: non-NIST keys (same field, source = orgId) from the S2 replay (amendment 3).
- Classes per (pair, key): equal; S1_only (expected: S2 has no initial state); S2_only (conflict); different (conflict); both unknown. NIST keys have no S1 counterpart and are not compared.
- C4 per pair: passes if it has no conflict. A pair with no comparable key is "no second source", not a pass. Conflicts are listed with commit date and S2 event time, not resolved.

## Amendment 2026-12-07 (5, correction of the S1 vs S2 comparison; written AFTER the first comparison output (commit 1780687) was seen)
- The first comparison (amendment 4) is invalid, not a result: it keyed S2 by sourceIdentifier (email or UUID) against S1 by orgId, left source-name prefixes in the S2 values (e.g. "VulDB ", "Cisco Systems, Inc. ", "CISA-ADP "), and classed an empty S2 state as a conflict. Its report stays in the repository as a failed first run.
- Change: values are normalized to the bare token (CWE id; CVSS vector without "CVSS:x.y/" prefix, parentheses or source-name prefix). The comparison is per (pair, field), pooling all non-NIST sources on each side (S1: cna and adp containers; S2: every source except NIST). Per-source comparison is dropped because the identifiers of the two sources can't be mapped from the data.
- An empty S2 state after events equals an empty S1 set. S1 non-empty while S2 has no event of the field before T is "S1_only expected" (S2 shows no initial state). S1 non-empty while S2 is known and different, or S2 non-empty while S1 is empty or different, is a conflict.
- Pass criteria, scope (T >= first commit) and pair-level C4 are unchanged from amendment 4.

## Amendment 2026-12-07 (6, post-hoc supplementary analysis; defined AFTER the v2 report was seen)
- Strict result (amendment 5 rules, unchanged and official): 9 of 41 comparable pairs with a conflict, all 15 conflicting rows of type "different". The 15 rows differ by vector length: S1 temporal metrics absent in S2, or S2 "not defined" defaults (E:X/CR:X/...) absent in S1.
- Supplementary, post-hoc: the same comparison on base metrics only (V2: 6, V3.1: 8, V4.0: 11 leading metrics). Reported next to the strict result, never replacing it.
- Pairs available for C4 are at most 41 of 60 (18 pairs predate the first cvelistV5 commit, 1 has no comparable field), below the 59 of the gate. NVD/CVE v5 is therefore PARTIAL under either reading.

## Amendment 2026-12-07 (7, C3 definition; written before any C3 value was computed)
- Scope: CVEs whose first cvelistV5 commit has a date later than 2023-03-28 (the baseline day). Others are "not measurable" (the first commit is a floor).
- Per (CVE, field) with field in CWE, CVSS V2, V3.1, V4.0: S1 first = date of the earliest commit whose record has a non-empty value set for the field (cna + adp pooled). S2 first = date of the earliest S2 event of that field from a non-NIST source. Lag = S2 first - S1 first, in days (signed).
- Pass (protocol C3): |lag| <= 1 day for at least 95% of measured CVE-fields and |lag| <= 7 days for all. Fields present in only one source are counted as "single source", not as passes.
- Coverage counts reported as they are: CVEs with no NIST event, ambiguous CPE rows. No rule change.
