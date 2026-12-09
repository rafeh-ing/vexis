# Data sources (Layer 0)

Rule: a licence or limit is filled only from the source's own page or from an observed response; otherwise "to confirm". Access date for every filled cell: see column "Checked on".

| Source | Used for | URL | Licence / ToS | Rate limits | Checked on | Status |
|---|---|---|---|---|---|---|
| EPSS | exploitation probability history (daily files) | https://epss.empiricalsecurity.com/ | free, attribution requested (to confirm on FIRST's page) | none documented found; downloader pauses 0.5 s | | licence to confirm |
| FIRST EPSS API | cross-check of scores | https://api.first.org/data/v1/epss | to confirm | none hit in 120 calls | 2026-12-06 | licence to confirm |
| CISA KEV (official feed) | exploitation events and dates | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | to confirm on CISA's page | none hit (1 download) | 2026-12-06 | licence to confirm |
| cisagov/kev-data (mirror, git history) | KEV as-of replay | https://github.com/cisagov/kev-data | CC0 1.0 (LICENSE file of the repository) | GitHub clone | 2026-12-06 | licence to re-check at repo |
| NVD change history API | CVSS, CWE, CPE events | https://services.nvd.nist.gov/rest/json/cvehistory/2.0 | to confirm (NVD terms of use) | 5 requests / 30 s without key, 50 with key (to confirm on NVD docs); key used | 2026-12-07 | limits to confirm |
| CVE Services API | datePublished of the sample | https://cveawg.mitre.org/api/cve/ | to confirm | none hit (20 calls, 1 s pause) | 2026-12-07 | licence to confirm |
| CVE List v5 (git) | CNA/ADP record history (from 2023-03-28 for the tested record) | https://github.com/CVEProject/cvelistV5 | to confirm (repository LICENSE) | GitHub API 60/h without token, 5000/h with token (observed: limit 5000) | 2026-12-07 | licence to confirm |
| RogoLabs/EPSS-History | independent copy of EPSS files | https://github.com/RogoLabs/EPSS-History | to confirm (repository LICENSE) | GitHub clone | 2026-12-06 | licence to confirm |
| Internet Archive CDX | pre-rewrite captures of EPSS files | https://web.archive.org/cdx/search/cdx | to confirm | 504 and outage pages seen on 2026-12-07 | 2026-12-07 | limits to confirm |
| Exploit-DB (git) | exploit first-commit dates | https://gitlab.com/exploit-database/exploitdb | to confirm (repository LICENSE) | git clone | 2026-12-07 | licence to confirm |
| Metasploit Framework (git) | module first-commit dates | https://github.com/rapid7/metasploit-framework | to confirm (repository LICENSE) | git clone | 2026-12-07 | licence to confirm |
| nuclei-templates (git) | template first-commit dates | https://github.com/projectdiscovery/nuclei-templates | to confirm (repository LICENSE) | git clone | 2026-12-07 | licence to confirm |
| OSV | package advisories | https://osv.dev | not used in Layer 0 | | | not used |

## FIRST EPSS model versions (to cite from FIRST's own page)
v2 2022-02-04, v3 2023-03-07, v4 2025-03-17, v5 2026-06-15 are observed in the file headers (D-003, Entry 004). Public release dates from FIRST's release notes: to confirm, with URL and access date.
