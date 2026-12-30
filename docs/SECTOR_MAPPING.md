# Sector mapping: method, rules and assumptions

This document explains how each CVE in the analysis gets one of five sectors, which assumptions that relies on, and where the mapping is weakest. It covers:

- **`data/sector_map.csv`**: the hand-curated vendor → sector table
- **`assign_sector()` in `scripts/analyze.py`**: the special-case and fallback rules

Status as of 2026-12-30: 350 hand-mapped vendor keys, 2,501 BVI 2026 CVEs and 290 KEV 2026 CVEs classified.

---

## 1. The taxonomy

The five sectors were chosen by the project lead, inspired by [Solutions to the vulnpocalypse](https://joshuasaxe181906.substack.com/p/solutions-to-the-vulnpocalypse-are). The sector is about **who is responsible for fixing the software**, not the industry of the customers using it.

| # | Sector | Definition used | Examples given by the project lead | Added during mapping |
|---|---|---|---|---|
| 1 | **Hyperscalers** | The largest platform companies and their subsidiaries | Google, Amazon, Meta, Apple | **Microsoft** (see A1), GitHub, Claris, Google's Go modules (`golang.org/x/*`) |
| 2 | **Large vendors** | Commercial company, or its parent, with annual revenue **> $5bn** | Adobe, IBM, Oracle, Cisco | Broadcom/VMware, Fortinet, Palo Alto, SAP, Siemens, ServiceNow, Atlassian, OpenAI, ByteDance |
| 3 | **Mid-market & small vendors** | Commercial company with revenue **< $5bn, or revenue unclear** | Ivanti, Citrix, Progress, GitLab | BeyondTrust, SonicWall, Mitel, F5, Check Point, open-core startups |
| 4 | **Open source** | Software maintained by a community, foundation, government or research body, or a widely used library | Apache, Linux, Mozilla, PHP | FFmpeg, curl, SQLite, OpenSSL, CNCF/OpenJS/Linux Foundation projects, Ghidra (NSA) |
| 5 | **Plugins & small projects** | CMS extensions, single-maintainer or niche apps, academic tools, and **the catch-all for anything else** | WordPress plugins | Rejetto HFS, REDCap, small GitHub projects, vendor `n/a` |

## 2. Decision procedure

For each vendor key, the first matching rule applies:

1. **Is it a hyperscaler or a hyperscaler subsidiary?** → Hyperscalers
2. **Is the software sold or maintained by a company?**
   - If the company or its parent earns > $5bn a year → **Large vendors**
   - Otherwise, or if revenue is unclear → **Mid-market & small vendors** (the project lead's default rule)
   - An open-source product counts as the company's when a company sells it or is its main maintainer (open-core). Examples: GitLab, n8n, Supabase, LiteLLM/BerriAI, NocoDB, wolfSSL.
3. **Is it a community, foundation, government or research project, or a widely used library?** → **Open source**
4. **Otherwise** (an extension, a small or single-maintainer app, or unknown) → **Plugins & small projects**

Rule 2 comes before rule 3. A company keeps its sector even when its product is open source.

## 3. How a CVE gets its vendor key (`scripts/build_dataset.py`)

- If the CVE is in KEV, use KEV's `vendorProject`. KEV names are cleaner.
- Otherwise use the first vendor in the CVE record's `containers.cna.affected[]` list that is not `n/a` or `unknown`.
- Lowercase and trim the name. No other normalisation is applied, so spelling variants are separate keys (see §7).
- CVEs with no CVE record, or no vendor at all, get the key `n/a`, which maps to Plugins & small projects.

## 4. Coverage

| How the sector was assigned | BVI 2026 CVEs | KEV 2026 CVEs |
|---|---:|---:|
| Hand mapping in `sector_map.csv` (including Red Hat override) | 2,428 (97.1%) | 290 (100%) |
| Fallback rules (§6) | 73 (2.9%) | 0 |

The script **stops with an error** if any of these vendors is missing from `sector_map.csv`:
- any KEV 2026 vendor
- any BVI vendor with 3 or more CVEs (`MANUAL_MIN_COUNT` in `analyze.py`)

The 350 map rows by sector are: Open source 169, Mid-market 124, Large 30, Plugins 19, Hyperscalers 8.

The map was built in two passes:
1. **First pass (223 rows):** all KEV 2026 vendors and every BVI vendor with ≥ 3 CVEs. For unfamiliar names, the product field in the data was checked first (e.g. `birkir` → prime CMS, `netcore` → Netis routers, `ohler55` → the `oj` Ruby gem).
2. **Tail review (127 rows, marked `(tail review)` in `basis`):** after a first run, the rules-based assignments were listed and obvious mistakes fixed. Known companies (OpenAI, ByteDance, GitHub, MongoDB, Supabase, n8n) and widely used libraries (lodash, axios, libexpat, vim, jsoup) had been sent to the catch-all.

## 5. Special cases

### Red Hat (`vendor_key == "red hat"`, 182 BVI CVEs)
Red Hat is the CNA for many upstream open-source bugs. Its records list Red Hat product names (mostly "Red Hat Enterprise Linux 10"), even though the bug is in an upstream component such as libxml2. The rule matches the start of the product name:

- `Red Hat Enterprise Linux…`, `Red Hat Hardened Images…`, `Red Hat build of…` → **Open source** (172 CVEs)
- any other Red Hat product (Satellite, Directory Server, Ansible, OpenShift AI, AI Inference Server) → **Large vendors**, because Red Hat is owned by IBM (10 CVEs)
- the GitHub org `redhatinsights` → Large vendors

### Ownership through acquisition
Products follow their current parent company:
- Langflow / DataStax → IBM
- HashiCorp → IBM
- Flowise → Workday
- Splunk → Cisco
- VMware → Broadcom
- Payload CMS → Figma (< $5bn, so Mid-market)
- Claris → Apple
- GitHub → Microsoft

### WordPress
KEV's 4 `WordPress` entries are **WordPress core**, so they map to Open source. WordPress *plugins* appear under their own vendor names (e.g. `saturday drive` → Ninja Forms) and map to Plugins & small projects.

### Non-commercial institutions
- Government and research bodies (NASA, NSA/Ghidra, CERN, ESA) → Open source
- Vanderbilt University (REDCap) → Plugins & small projects, because it is an academic tool and not a vendor (a judgment call, see A4)

## 6. Fallback rules (vendors not in the map)

Vendors with 1–2 BVI CVEs that are not in the map:
- name contains `foundation`, `project` or `community` → **Open source** (17 CVEs)
- anything else → **Plugins & small projects** (56 CVEs)

**Open source by rule (14 vendors):** academysoftwarefoundation, alsa-project, blender foundation, cortezaproject, eclipse foundation, gnutls project, libexpat project, lockerproject, openbankproject, oras-project, ray-project, rsyncproject, sparkle-project, wikimedia foundation.

**Plugins & small projects by rule (46 vendors):** @appium, alistgo, arnoesterhuizen, baptistearno, caliptra, camaleon cms, dkjensen, docmost, fosrl, franchidesign, goauthentik, hahwul, helpyio, huginn, idocoh, jcharis, jhorowitz, karakeep-app, lostisland, mailcow, mangroup, o6 automation, openidentityplatform, openlistteam, openmeter, opensourcepos, os4ed, pelicanplatform, photoview, printfriendly, pyload, remix-run, risesoft-y9, rustfs, sagredo, shahadul878, siyuan-note, statcounter, teableio, trusttunnel, woahai321, xierongwkhd, xorbitsai, xuxueli, zhutoutoutousan, zyddnys.

**Rules-based assignments that are probably wrong** (not yet corrected; none is in KEV, so Q1 and the 11-CVE table are unaffected):

| Vendor key | Rule gave | Likely correct | Why |
|---|---|---|---|
| `remix-run` | Plugins & small | Large vendors | Remix is owned by Shopify (rev > $5bn) |
| `mangroup` (D-Tale) | Plugins & small | Large vendors | Man Group, a large asset manager. It's an open-source tool, but by the rules in §2, Large vendors |
| `caliptra` | Plugins & small | Open source | CHIPS Alliance / Linux Foundation project |
| `o6 automation` (open62541) | Plugins & small | Open source | Widely used open-source OPC UA library |
| `goauthentik`, `huginn`, `appium`, `mailcow`, `pyload` | Plugins & small | Open source or Mid-market | Well-known open-source projects or small companies |
| `lockerproject` | Open source | Plugins & small | Matched only because of "project" in the name |

Fixing all of these would move about 10 BVI CVEs, under 0.5 percentage points for any sector.

## 7. Assumptions and their effect

| ID | Assumption | Effect on results |
|---|---|---|
| **A1** | **Microsoft is a Hyperscaler.** It wasn't on the project lead's list but is one by any usual definition. | **High.** Microsoft is 269 BVI CVEs and 33 KEV CVEs. As a Large vendor instead: Hyperscalers 340→71 (BVI), 49→16 (KEV); Large vendors 35→304, 65→98; and CVE-2026-33824 moves, so the 11 would have 1 Large vendor. |
| **A2** | **Revenue figures were not checked.** The numbers in `basis` ("rev ~$6bn") are approximate recall of public figures from around FY2024/25, written during mapping, not read from filings. | Medium for companies near $5bn (A3); low elsewhere. |
| **A3** | **Borderline companies**: Atlassian (~$5.2bn → Large), Fortinet (~$6bn → Large), Arista (~$7bn → Large), OpenAI (→ Large). Unclear revenue, so Mid-market by rule: Citrix / Cloud Software Group, Netcore/Netis, Anthropic. | Low–medium. All of them combined account for ~20 KEV CVEs and ~10 BVI CVEs. |
| **A4** | **Line between Open source and Plugins & small projects.** Widely used single-maintainer libraries (Starlette, cJSON, oj, vm2, simple-git) → Open source; niche apps (Rejetto HFS, DoraCMS, claudecodeui) → Plugins & small. Based on judgment of how widely used each one is, not measured stars or downloads. | Medium for the BVI split between these two sectors; one of the 11 (Rejetto) depends on it. |
| **A5** | **Open-core startups are vendors.** Companies selling an open-source product (GitLab, n8n, Supabase, BerriAI, Mattermost) → Mid-market, not Open source. | Medium. Moves maybe 100+ BVI CVEs from Open source to Mid-market. |
| **A6** | **Red Hat → Open source** for RHEL-packaged CVEs (§5). | Medium for BVI (172 CVEs); none of the 11. |
| **A7** | **One vendor per CVE.** The 32 BVI CVEs listing more than one vendor use the first real one. | Low. |
| **A8** | **No name normalisation.** `rocket.chat`/`rocketchat`, `apache`/`apache software foundation`, `oracle`/`oracle corporation` and `ubiquiti`/`ubiquiti inc` are each mapped separately to the same sector. | None today, but a new variant falls to the fallback rules unless it has ≥ 3 CVEs. |
| **A9** | **Sector = vendor type, not customer industry.** Nothing here says whether a CVE hits healthcare, energy, etc. OpenEMR and Orthanc are healthcare software but map to Open source. | Determines what the research question means. |

## 8. How to change the mapping

1. Edit `data/sector_map.csv` (columns `vendor_key,sector,basis`). Quote any field that contains a comma. `sector` must be one of the five exact names in §1, or the script stops with an error.
2. To change how many CVEs a vendor needs before it must be hand-mapped, edit `MANUAL_MIN_COUNT` in `scripts/analyze.py`.
3. To change the Red Hat rule or the fallback rules, edit `RH_OSS_PREFIXES`, `FOUNDATION_WORDS` and `assign_sector()` in `scripts/analyze.py`.
4. Re-run `.venv/bin/python scripts/analyze.py`. Each CVE's assigned sector, `sector_basis` and `sector_source` (`manual`/`rule`) are written to `outputs/bvi_2026_with_sector.csv` and `outputs/kev_2026_with_sector.csv`.

## 9. Suggested improvements

- Check revenue for the A3 companies against filings and put the source URL in `basis`.
- Fix the rules-based assignments listed in §6.
- Run a sensitivity check: rerun with Microsoft as a Large vendor (A1) and report both sets of results.
- Add a vendor-name normalisation table (A8).
- Use GitHub stars or package downloads to separate Open source from Plugins & small projects, instead of judgment (A4).
