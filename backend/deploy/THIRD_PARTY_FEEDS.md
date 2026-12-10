# Third-party rules and feeds

Every external source Omnia ships or downloads, with its URL and licence. Downloaded copies live
under `data/feeds/` (never in Git); each installation downloads its own copy straight from the
source and Omnia does not redistribute the data. Only sources whose licence allows commercial use
are shipped or downloaded by default. Each Difesa Reale agent appends its own section.

## Malware engine (`backend/src/malware_engine.rs`, `malware_feed.rs`)

| Source | What | URL | Licence | How |
|---|---|---|---|---|
| ReversingLabs YARA rules | 308 YARA rules (malware families) | https://github.com/reversinglabs/reversinglabs-yara-rules | MIT | Committed in `backend/rules/yara/reversinglabs/` (list and commit in `backend/rules/yara/ATTRIBUTION.md`) |
| Malpedia YARA-Signator rules | 1688 YARA rules (one per malware family, 1679 Windows, 9 Linux), TLP:WHITE only | https://github.com/malpedia/signator-rules (release 2026-09-17) | CC BY-SA 4.0 (README: "allowing commercial usage"); attribution in `backend/rules/yara/malpedia/LICENSE.md` | Committed unmodified in `backend/rules/yara/malpedia/` (list in `backend/rules/yara/ATTRIBUTION.md`); compiled lazily with the other rules, released after 10 min idle |
| yara-x | YARA engine (Rust crate) | https://github.com/VirusTotal/yara-x | BSD-3-Clause | Cargo dependency |
| abuse.ch MalwareBazaar, recent export | SHA-256 of malware samples of the last 48 h | `https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv` | abuse.ch terms of use (effective 2025-11-04): free for not-for-profit use only, commercial use "may require a paid subscription" via Spamhaus. **Not downloaded by default.** | Daily, only when the operator sets their own key in `OMNIA_ABUSECH_AUTH_KEY` (their own agreement with abuse.ch); stored in `data/feeds/malware_sha256_malwarebazaar.txt` (not in Git) |
| Local list | SHA-256 supplied by the operator | `data/feeds/malware_sha256_custom.txt` | the operator's | Read as is, never downloaded |

Note: the spec assumed MalwareBazaar data is CC0. As of 2026-11-03 the abuse.ch terms give CC0 only
for Feodo Tracker, SSL Blacklist and YARAify; MalwareBazaar exports need an Auth-Key and are
not-for-profit only. Hence the opt-in above.

### Malpedia rules: weight (4 GB budget)

Measured on 2026-11-03 on the development machine (8 cores, busy with other builds; yara-x with
optimised dependencies; `cargo test --test it malware_feeds_s5::measure -- --ignored --nocapture`):

| Bundle | Rules | Compile (first scan) | Process RSS after compile | 8 MiB file scan |
|---|---|---|---|---|
| Before (ReversingLabs + Omnia) | 309 | 3.4 s | 113 MiB (peak 121) | 44 ms |
| With Malpedia | 1997 | 11 s | 167 MiB (peak 175) | 100 ms |
| Malpedia alone | 1688 | 8–9 s | +58 MiB | — |

About +55 MiB and +8 s once per load: well inside the 4 GB budget, so the full set ships (no
subset), also with `OMNIA_PROFILE=lite`. As before, the rules are compiled on the first scan
(in a blocking task) and dropped after 10 minutes without scans.

### YARAify (abuse.ch): considered, not used

Checked on 2026-11-03:

- abuse.ch terms of use (https://abuse.ch/terms-of-use/, effective 2025-11-04, updated
  2026-10-21), section 3.4: YARAify data is free to use under CC0 for commercial and non-commercial
  purposes.
- But YARAify publishes **no hash export** (no list or CSV of SHA-256; `/export/` answers 404). Its
  data is reachable only through the Community API (https://yaraify.abuse.ch/api/), where every
  call needs an `Auth-Key` header bound to a personal abuse.ch account, and the API page says that
  use "by companies, networks, or individuals with commercial or for-profit needs may require a
  paid subscription". The hash queries also work by sending a hash or rule name to abuse.ch, and
  the only bulk download (`yaraify-rules.zip`) is a ZIP archive of community rules with mixed
  licences.
- Omnia ships no key, sends nothing and accepts no archive, so no YARAify source was added. A
  later option is an operator-supplied key, as for MalwareBazaar, once abuse.ch offers a plain
  hash export.

### Antivirus on the server

The rule files and hash lists describe malware and can be flagged by an antivirus; see
`backend/deploy/README-antivirus.md` (exclude the Omnia folder from the scans).

## Threat intelligence IP blocklists (`backend/src/threat_feeds.rs`)

Checked on 2026-11-03. Used by `threat_intel::check_ip` (threat records, canary traps,
`POST /api/security/threat-intel/check`); status in `GET /api/security/threat-intel/status`.

| Id | Source | URL | Licence / terms | Refresh |
|----|--------|-----|-----------------|---------|
| `feodo` | abuse.ch Feodo Tracker, Botnet C2 IP Blocklist (recommended) | https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt | CC0: abuse.ch terms of use (https://abuse.ch/terms-of-use/, section 3.4) say Feodo Tracker, SSLBL and YARAify data are free to use without limitations for commercial and non-commercial purposes. Best effort, no liability for false positives. | 6 h (abuse.ch generates it every 5 min and suggests 5–15 min; 6 h is well inside that) |
| `spamhaus_drop` | Spamhaus DROP (IPv4) | https://www.spamhaus.org/drop/drop_v4.json | Spamhaus DROP terms (https://www.spamhaus.org/drop/terms/): free of charge regardless of size or business type; credit Spamhaus and keep the date and copyright with the data; the "Spamhaus" name must not be used in marketing or promotional material; Spamhaus may revoke the right to use the lists. | 24 h (Spamhaus: not more than once a day from the website, never more than once an hour) |
| `builtin` | Hardcoded entries in `generated_tables.rs` (`IOC_NETWORKS`, `MALICIOUS_IPS`) | — | Omnia's own; used only while no downloaded copy exists (offline fallback) | — |

Rules applied to every download: HTTPS only, no redirects, 30 s timeout, size cap (1 MB Feodo,
4 MB DROP), the whole answer must parse (an HTML page, a truncated file or an unknown line is
rejected) before it atomically replaces the previous copy; on failure the last good copy stays and
the source is not tried again for an hour. `OMNIA_THREAT_FEEDS=off` stops the downloads.

### Considered and not used

- **abuse.ch SSLBL Botnet C2 IP Blacklist** (`sslipblacklist.txt`, CC0): deprecated by abuse.ch on
  2025-01-03; the file is published empty.
- **Spamhaus EDROP**: merged into DROP on 2024-04-10, no longer published separately.
- **FireHOL level1** (`firehol_level1.netset`): an aggregate of dshield, feodo, fullbogons and
  spamhaus_drop. The DShield block list is CC BY-NC-SA 2.5 (non-commercial), and FireHOL states
  that the lists are the property of their maintainers, so the aggregate cannot be used
  commercially. It also lists private ranges (10.0.0.0/8, 192.168.0.0/16) as bogons. Its feodo and
  spamhaus_drop parts are taken from the original sources above.
- **Spamhaus DROPv6**: allowed by the same terms; not used yet because the lookup is IPv4 only.

## Vulnerability lists (`backend/src/vuln/`)

Off by default: an Admin switches the download on in Vulnerabilities (`PUT /api/vuln/settings`);
`OMNIA_VULN=off` disables it on the server. The files are downloaded over HTTPS (no redirects,
size-capped), read as a stream into SQLite and deleted; matching is local. Omnia never sends
product names, versions, hostnames or hashes to an online lookup API.

| Source | What | URL | Licence | How |
|---|---|---|---|---|
| CISA Known Exploited Vulnerabilities | CVEs exploited in the wild | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | CC0 1.0 (as stated by CISA; the page answered 403 to automated checks on 2026-11-05, licence taken from the CISA KEV catalogue terms) | Daily |
| NVD CVE JSON 2.0 feeds | CVEs, CVSS, affected CPE ranges | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz`, `nvdcve-2.0-modified.json.gz` | US government public data; NVD terms of use: "This product uses data from the NVD API but is not endorsed or certified by the NVD." (shown in the view) | Modified feed daily; one feed per year from 2010 (last 5 years with `OMNIA_PROFILE=lite`), every 30 days |
| OSV AlmaLinux | AlmaLinux advisories (rpm) | https://storage.googleapis.com/osv-vulnerabilities/AlmaLinux/all.zip | MIT | Weekly, opt-out in the settings |
| OSV Rocky Linux | Rocky Linux advisories (rpm) | https://storage.googleapis.com/osv-vulnerabilities/Rocky%20Linux/all.zip | BSD | Weekly, opt-out in the settings |
| OSV Alpine | Alpine secdb (apk) | https://storage.googleapis.com/osv-vulnerabilities/Alpine/all.zip | CC BY-SA 4.0 | Weekly, opt-out in the settings |
| CISA ICS and ICSMA advisories (session 19e) | Advisory id, title, date, CVEs, affected vendor / product / versions of industrial and medical devices | https://codeload.github.com/cisagov/CSAF/zip/refs/heads/develop (the archive of CISA's CSAF repository; only `csaf_files/OT/white/<year>/icsa-*.json` and `icsma-*.json` are read, from 2010, last 5 years with `OMNIA_PROFILE=lite`) | US federal government work, public domain in the US (17 U.S.C. 105), documents marked TLP:WHITE/CLEAR (see `cisa_csaf` below) | Every 3 days, **off** until an Admin switches it on; it names the advisory of a finding, it creates no finding |

Imported by hand (session 19g, a server without internet): an Admin downloads the same official
files (KEV, NVD year and modified feeds, the three OSV exports; not the CISA ICS archive) on a
connected computer and uploads them on the Updates page (`POST /api/vuln/import/:feed`). The
addresses come from `feeds::IMPORT_FEEDS` (also in `GET /api/vuln/status`, `manual_import`). For
NVD, the official `.meta` file next to each feed
(`https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.meta`, `nvdcve-2.0-modified.meta`) can
be uploaded first: its SHA-256 and size are then checked. No one signs these files: Omnia checks
format and size caps only, as for a download.

Not used: OSV Debian (no licence stated on the OSV data page), OSV Ubuntu (CC BY-SA 4.0 but about
800 MB unpacked), online lookup APIs (NVD API, OSV API: they would receive the product names).
dpkg packages are therefore reported as "not identified".

Debian and Ubuntu lists (session 19f): the Debian Security Tracker and the Ubuntu security data
(OVAL, USN) are **not** used either: their terms for redistribution inside another product were not
clear enough, and Omnia ships no list whose licence is unclear. No other list is downloaded for
these systems. A Debian/Ubuntu server shows instead the security
updates its own package manager reports (no external list) and NVD findings for about 30 well-known
upstream programs, each marked "possible false positive: the distribution may already have fixed
it" (`docs/SSH_INVENTORY.md`).

## Threat and news centre (`backend/src/threat_news/`, session 11)

Checked on 2026-11-06 on each source's own website. Only two CISA sources are on out of the box
(KEV and the CSAF advisories); every other source is opt-in (`PUT /api/threat-news/sources/:id`, Admin). Each installation
downloads straight from the source; Omnia never redistributes the items. Rules for every download:
fixed HTTPS URL written in code (never from user input or feed content), GET only, no redirects,
60 s timeout, size cap per source; XML is read as a stream and refused when it carries a DTD (no
external or custom entities: no XXE), nesting depth, item count (500) and text lengths are capped;
HTML is stripped (plain text stored, never rendered as HTML), links are kept only when they are
`https://`; an HTML page, a broken feed or an oversized answer keeps the stored items. Retention:
5,000 items and 180 days (Lite: 1,500 and 90 days). `OMNIA_THREAT_NEWS=off` stops the job; test
runs never download. Nothing about the company is sent to a source.

"Summary" says whether the licence lets Omnia store and show the item's summary; "title + link"
sources keep only the title, date, link and the CVE ids named in the title or text.

| Id | Source | URL | Licence / terms (page) | Summary | Refresh | Default |
|----|--------|-----|------------------------|---------|---------|---------|
| `cisa_kev` | CISA Known Exploited Vulnerabilities | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | CC0 1.0 / US federal work. Downloaded once for both features: the vulnerability database (`vuln_kev`) keeps the catalogue, the news centre turns it into items and sets `exploited` on any item naming a KEV CVE. | yes | 24 h | on |
| `cisa_csaf` | CISA advisories, IT and OT/ICS, as CSAF 2.0 JSON | https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/ (`IT/white/` and `OT/white/`: `changes.csv`, then `YYYY/<id>.json`) | CISA's own repository (https://github.com/cisagov/CSAF, no licence file): US federal government work, public domain in the US (17 U.S.C. 105). Every document is marked TLP:WHITE and its legal notice says further dissemination is governed by that marking (TLP:WHITE/CLEAR: no limit); DHS gives no warranty and endorses no product. CISA also republishes vendor CSAFs: their text is quoted as published. | yes | 6 h | on |
| `cisa_advisories` | CISA Cybersecurity Advisories (RSS) | https://www.cisa.gov/cybersecurity-advisories/all.xml | Public domain, US federal work (https://www.cisa.gov/linking-policy: "It is a public domain website"); advisories are TLP:CLEAR. Quoted vendor text keeps its copyright; no logo, no implied endorsement. | yes | 6 h | off (see below) |
| `cisa_ics` | CISA ICS Advisories (RSS) | https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml | as above | yes | 6 h | off (see below) |
| `ncsc_uk` | NCSC UK (reports, guidance, blog) | https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml | Crown copyright, Open Government Licence v3.0 (https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions). Attribution shown with each item: "Contains public sector information licensed under the Open Government Licence v3.0. Source: NCSC". | yes | 6 h | on (since 2026-11-11) |
| `bsi_certbund` | BSI CERT-Bund WID advisories (German) | https://wid.cert-bund.de/content/public/securityAdvisory/rss | BSI terms of use (https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html): free for non-commercial purposes, commercial use needs an agreement with the BSI; the source must be named. Omnia is used by companies, so title + link only. | no | 6 h | on (since 2026-11-11) |
| `csirt_it` | CSIRT Italia, ACN (Italian) | https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192 (the old csirt.gov.it feed answers 403; csirt.gov.it redirects to ACN) | ACN legal notes (https://www.acn.gov.it/portale/note-legali): no reproduction without written permission, strictly personal use excepted. Title + link only (a title with its link is a reference, not a reproduction); summaries would need ACN's written permission. | no | 6 h | on (since 2026-11-11) |
| `cert_eu` | CERT-EU Security Advisories | https://cert.europa.eu/publications/security-advisories-rss | CC BY 4.0 under Commission Decision 2011/833/EU (https://cert.europa.eu/legal-notice). Attribution: "Source: CERT-EU (CC BY 4.0), summary shortened". | yes | 24 h (feed ttl 1440) | on (since 2026-11-11) |
| `jpcert` | JPCERT/CC (English) | https://www.jpcert.or.jp/english/rss/jpcert-en.rdf | Site guide (https://www.jpcert.or.jp/guide.html, Japanese, updated 2026-10-05): quoting with source, title and URL is free; reproduction and redistribution need permission. Title + link only. | no | 12 h | on (since 2026-11-11) |
| `acsc` | Australian Cyber Security Centre alerts | https://www.cyber.gov.au/rss/alerts | CC BY 4.0, © Commonwealth of Australia, ASD (https://www.cyber.gov.au/about-us/copyright); logos and third-party content excluded. **The site did not answer from the development network on 2026-11-06**: the licence comes from the site's copyright page as indexed by search engines and the feed URL is not verified; a failing download only shows its error on the sources page. | yes | 6 h | off |
| `cccs` | Canadian Centre for Cyber Security, alerts and advisories | https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en | Government of Canada terms (https://www.canada.ca/en/transparency/terms.html): reproduction without charge or further permission for non-commercial purposes, accurate and with the source named; commercial redistribution needs permission. Showing the items inside the organisation is not redistribution; nothing is resold. The feed's summary is empty, so the summary is a plain-text excerpt of the content. | yes | 6 h | on (since 2026-11-11) |
| `euvd` | ENISA EU Vulnerability Database | https://euvdservices.enisa.europa.eu/api/lastvulnerabilities | ENISA legal notice (https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice): reproduction authorised provided the source is acknowledged. | yes | 6 h | on (since 2026-11-11) |
| `github_advisories` | GitHub Advisory Database (reviewed) | https://api.github.com/advisories?type=reviewed&per_page=50 | CC BY 4.0; attribution by linking to the GitHub Advisory Database (https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features). One request per refresh, well under the 60/hour unauthenticated limit. | yes | 6 h | on (since 2026-11-11) |
| `sans_isc` | SANS Internet Storm Center diaries (summary feed) | https://isc.sans.edu/rssfeed.xml | CC BY-NC-SA 4.0 (site footer); the ISC allows use to protect your own company's network and forbids resale (https://isc.sans.edu/api/). Omnia shows the items inside the organisation only and never resells them; the full-text feed is not used. | yes | 3 h (feed ttl 30 min) | on (since 2026-11-11) |

### Considered and not used

- **CERT-In** (India): no RSS/Atom feed on the site, and its copyright policy
  (https://www.cert-in.org.in/s2cMainServlet?pageid=COPYRIGHTPOCY) allows reproduction only after
  permission requested by e-mail. Scraping the HTML pages would need the same permission.
- **OSV.dev**: the data has no single licence; each record carries its source's (GitHub CC BY 4.0,
  Ubuntu CC BY-SA 4.0, Chainguard/Wolfi CC BY-NC-ND 4.0, ...). There is no news feed, only a
  change index (`modified_id.csv`) that would need one request per record, and the open-source
  package advisories it would add come from the GitHub Advisory Database above.
- **abuse.ch MalwareBazaar**: needs an `Auth-Key` bound to a personal account and its data is for
  not-for-profit purposes only (https://abuse.ch/terms-of-use/); companies would need a paid
  subscription. Left out.
- **abuse.ch Feodo Tracker**: CC0, but it is a list of C2 IP addresses, not news, and Omnia
  already downloads it for threat intelligence (`threat_feeds.rs`, above); its hits appear in
  Omnia's own detections ("Attacchi in corso"). The Feodo page also says its datasets are
  currently empty.

### CISA's website answers 403 to automated clients: the advisories come from CSAF

On 2026-11-06 `www.cisa.gov/cybersecurity-advisories/*.xml` (and
`www.cisa.gov/sites/default/files/csaf/provider-metadata.json`) answered HTTP 403 to a plain client
with Omnia's own User-Agent (bot protection), while a browser reaches them. Omnia does not disguise
itself as a browser. The KEV JSON (`/sites/default/files/feeds/...`) answers 200.

So the advisories come from CISA's CSAF repository on GitHub (`cisa_csaf`, on by default), and the
two RSS sources are off by default, opt-in, with a note on the sources page. How `cisa_csaf` reads:

- per folder (`IT/white/`, `OT/white/`) one `changes.csv` (CSAF ROLIE layout, `path,timestamp`,
  newest first) from raw.githubusercontent.com: no GitHub API call, so the 60 requests/hour limit
  of the unauthenticated API is not used at all;
- then the advisories changed since the last good run (one day of overlap), at most 30 per folder
  and run (the newest 30 on the first run): about 2 to 10 requests every 6 hours;
- the base URL is fixed in code; from the list only a file name of the form `YYYY/name.json`
  (lower-case letters, digits, dashes) is accepted, anything else in the list is ignored, and the
  downloader refuses any URL that is not under the source's fixed URL;
- each file is capped at 2 MB and must be a CSAF 2.x document; a broken file is skipped, an
  unreadable list fails the run and keeps the stored items;
- item: title from `document.title`, link from `document.references` (the advisory page on
  www.cisa.gov when present, else the CSAF file itself; https only), date from
  `document.tracking.initial_release_date`, severity from the highest CVSS v3/v4 base score, CVEs
  from `vulnerabilities[].cve`, products `vendor:product` from the product tree, summary from the
  note of category `summary`.
