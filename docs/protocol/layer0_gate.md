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
