# L0_04 protocol: PoC / exploit first-seen dates (fixed 2026-12-07, before any PoC history was read)

## Sample
The 20 CVEs of docs/protocol/l0_03_sample.csv (no new draw).

## Sources and timestamp
- X1: exploit-database git repo; X2: metasploit-framework git repo; X3: nuclei-templates git repo.
- For each CVE and source: first-known = committer date of the earliest commit that adds a file referencing the CVE (found with git log --diff-filter=A on a local clone). Fields avoided as timestamps: GitHub created_at, author date, date_published, disclosure_date. They are read only as comparison values.
- Clones are made once; each HEAD SHA is recorded. Nothing is fetched after.

## Measurements (per CVE and source)
- Presence: does the CVE have an entry at HEAD.
- Timestamp quality: |first commit date - the source's own date field| in days. Distribution reported.
- Order check: does the first commit date precede the CVE's first KEV listing (reference only).

## Pass criteria (gate C1 to C4)
- C1: every used first-known date comes from a commit.
- C2: share of the 20 CVEs with at least one source present, reported with the per-source share.
- C3: |commit date - own date field| <= 1 day for at least 95% of present items and <= 7 days for all.
- C4: for items present in two sources, the earlier first-commit date is reported with the difference; not a pass/fail on its own (no ground truth).
- Not counted as pass: a bulk import commit (a commit that adds more than 500 files). These are listed, and their date is a floor, not a publication time.

## Not done
No CVE is replaced after the data is seen. Absences stay in the table as gaps.
