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
