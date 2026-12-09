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

## Amendment 2026-12-07 (1, before any PoC history was read)
- Clone HEADs: exploitdb d0360a4a8b5a47efdca20895c72327527e45d95e (3786 commits), metasploit a7c9aaf27e4b85605eacf46c78a4c52980f204e6 (84063), nuclei 758c2842a3993b79275f286915fcf0b0ef40059c (78371). Blobless clones.
- CVE-to-file mapping is read at HEAD only to locate files: X1 from files_exploits.csv (column codes), X2 from db/modules_metadata_base.json (references), X3 by file name CVE-ID.yaml. First-known = committer date of the earliest commit adding that path (git log --follow --diff-filter=A). With several files per CVE, the earliest.
- X3 (nuclei) has no own date field: C3 is not measurable for X3; presence and first-commit date are reported.
- Bulk import = the first commit adds more than 500 files; reported as floor, not as pass.
- A CVE absent at HEAD may have been removed from the source; this is a coverage limit, reported as such.

## Amendment 2026-12-07 (2, written AFTER the first probe output was seen)
- Metasploit disclosure_date is the vulnerability disclosure date, not a module publication date. The lag commit date minus disclosure_date is therefore not a timestamp-quality measure for X2 and is reported only as information. C3 is measurable for X1 only (1 item in this sample).
- The "commit before KEV" count is per CVE-source row (7 rows, 6 CVEs), not per CVE.
- With 6 of 20 CVEs present (0 of 10 non-KEV), the sample cannot reach the 59 pairs of C4. No CVE is added or replaced.

## Amendment 2026-12-07 (3, written AFTER inspecting CVE-2022-0995)
- Defect found: git log --follow attributed the history of cve_2021_3493_overlayfs.rb to modules/exploits/linux/local/cve_2022_0995_watch_queue.rb (rename detection), giving a first commit of 2021-12-01 that belongs to another CVE's module. The "before KEV" flag of that row is invalid.
- Change: first-known = committer date of the earliest commit that adds the exact path (git log --diff-filter=A, no --follow). For a file renamed later this is the rename date: an upper bound, never earlier than the true first appearance.
- Probe rerun after this change. The first run (commit 771be60) stays in the repository as a run with a defect.
