# Data sources (Layer 0)

Rule: a cell is filled only from the source's own page, or from an observed response. "READ" means not yet read. Access date for all filled cells: 2026-12-17.

| Source | Used for | Licence / ToS | Rate limits | Status |
|---|---|---|---|---|
| EPSS daily files (https://epss.empiricalsecurity.com/) | score history | FIRST EPSS Usage Agreement: free to the public, attribution requested ("See EPSS at https://www.first.org/epss"). Text read via ScanCode LicenseDB; homepage https://www.first.org/epss/#Usage-Agreement not read | none stated; downloader pauses 0.5 s | licence text via secondary copy |
| FIRST EPSS API (https://api.first.org/data/v1/epss) | cross-check | READ (terms) | 1000 requests per minute for public endpoints, HTTP 429 beyond (api.first.org); endpoint marked BETA; `date` parameter documented since 2021-04-14 | limits confirmed |
| CISA KEV feed | events, dates | CC0, identical to https://www.cisa.gov/sites/default/files/licenses/kev/license.txt (per kev-data README); CISA page itself not read | none stated; one download | licence per mirror README |
| cisagov/kev-data | KEV history | CC0 1.0 (LICENSE file read 2026-12-17 and README); third-party links keep their own licences; CISA logo and DHS seal may not be used | GitHub clone | confirmed |
| NVD API 2.0 and change history (https://nvd.nist.gov/developers/start-here) | CVSS, CWE, CPE events | NVD Terms of Use, accepted when requesting a key (text READ) | 5 requests per rolling 30 s without key, 50 with key; sleep several seconds between requests recommended | limits confirmed |
| CVE Services API | datePublished | CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse): perpetual, worldwide, non-exclusive, no-charge, royalty-free licence; reproduce the copyright notice and licence in copies. Text via SPDX cve-tou | none stated found | licence via SPDX copy |
| CVE List v5 (https://github.com/CVEProject/cvelistV5) | CNA/ADP history | use per CVE Program Terms of Use (repository README). Note in README: dates of pre-2023 records corrected 2024-09-17; date normalization 2026-02-16 to 2026-02-28 | GitHub API 5000/h with token (observed); raw.githubusercontent.com returned HTTP 429 on 2026-12-16 | licence confirmed; date corrections noted |
| Internet Archive CDX | pre-rewrite captures | https://archive.org/about/terms.php (text READ) | no hard rate limit, "be respectful" (quoted by third parties); 504 and outage pages observed 2026-12-07 | terms READ |
| Exploit-DB git | PoC dates | GNU GPL v2 (LICENSE file, header read 2026-12-17). Layer 0 stores only commit dates and file paths, no exploit code | git clone | confirmed |
| Metasploit git | PoC dates | Rapid7 copyright, BSD-style redistribution conditions (LICENSE file, first lines read 2026-12-17; exact clause count not read) | git clone | confirmed (type), full text not read |
| nuclei-templates git | PoC dates | MIT, Copyright 2025 ProjectDiscovery (LICENSE file, read 2026-12-17) | git clone | confirmed |
| RogoLabs/EPSS-History | independent EPSS copy | Apache-2.0 (GitHub sidebar and LICENSE file, read by the author 2026-12-18). README: the EPSS data itself stays under FIRST's terms of use; the repository licence does not replace them | git clone | confirmed |
| OSV | not used in Layer 0 | n/a | n/a | not used |

## EPSS model start dates
Observed in the file headers (D-003): v2 2022-02-04, v3 2023-03-07, v4 2025-03-17, v5 2026-06-15; v1 has no header. Three secondary sources quoting FIRST's data page give the same dates and v1 as 2021-04-14. FIRST's data page itself (https://www.first.org/epss/data) was not read.
