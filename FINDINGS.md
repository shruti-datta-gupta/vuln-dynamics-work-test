# AI-found vulnerabilities × KEV × sector — 2026 snapshot

**Snapshot:** BVI ledger 2026-12-30 · CISA KEV catalog 2026.12.30 · CVE List V5 (local clone) · EPSS 2026-12-30
**Scope:** CVE-2026-* IDs only. "AI-found" = listed in the Berkeley Vulnerability Initiative (BVI) ledger. "Exploited" = listed in CISA KEV.

## TL;DR

1. **11 of the 2,501 AI-found 2026 CVEs (0.44%) are in KEV.** For all 119,540 published 2026 CVEs the rate is 0.24% (290 in KEV), so AI-found CVEs show up in KEV about **1.8× as often** as the average 2026 CVE. AI-found CVEs are 2.1% of all 2026 CVEs and 3.8% of the 2026 KEV entries.
2. **Sectors of the 11:** Open source 6 (55%), Hyperscalers 2, Mid-market & small vendors 2, Plugins & small projects 1, **Large vendors 0**.
3. **AI finds bugs in different places from where attackers exploit them.** 68% of AI-found CVEs are in open source. In KEV 2026, 68% of entries are commercial vendors: mid-market 46% and large vendors 22%. Large vendors make up only 1.4% of AI-found CVEs. The 11 AI-found-and-exploited CVEs follow the AI-found mix, not the KEV mix.

> **Framing caveat:** none of these sources records whether AI was used to *exploit* a vulnerability. "AI-exploited" in this report means "found by an AI system, then exploited in the wild by someone".

## Q1 — How many AI-found CVEs were exploited?

| Group | CVEs | In KEV | Rate |
|---|---:|---:|---:|
| AI-found (BVI 2026) | 2,501 | 11 | 0.44% |
| All published 2026 CVEs | 119,540 | 290 | 0.24% |

Notes on the counts:
- The 2026 total of 119,540 excludes 1,698 rejected records.
- 5 of the BVI CVEs have no CVE List record yet (CVE-2026-160199, -162305/6/7, -162312). These are the newest CVEs, published on or around 2026-12-30.

The 11 come from 9 different labs. No lab has more than 2: Hacktron AI 2, Calif.io 2, and 1 each for XINT, Microsoft (MDASH), Horizon3.ai, Striga, Anthropic (Claude), Neo, and OpenAI (Codex).

| CVE | Vendor / product | Sector | Found by | CVSS | EPSS | Days to KEV | Ransomware |
|---|---|---|---|---:|---:|---:|---|
| CVE-2026-1731 | BeyondTrust Remote Support / PRA | Mid-market | Hacktron AI | 9.9 | 0.94 | 7 | **Known** |
| CVE-2026-5430 | WSO2 multiple products | Mid-market | Hacktron AI | 10.0 | 0.77 | 49 | – |
| CVE-2026-33824 | Microsoft IKE Service Extensions | Hyperscaler | Microsoft (MDASH) | 9.8 | 0.78 | 126 | – |
| CVE-2026-111497 | Google Brotli | Hyperscaler | OpenAI (Codex) | 9.2 | 1.00 | 5 | – |
| CVE-2026-31431 | Linux kernel | Open source | XINT | 7.8 | 1.00 | 9 | – |
| CVE-2026-34197 | Apache ActiveMQ | Open source | Horizon3.ai | 8.8 | 0.99 | 9 | – |
| CVE-2026-34486 | Apache Tomcat | Open source | Striga | 7.5 | 0.98 | 117 | – |
| CVE-2026-64849 | MLflow | Open source | Neo | 8.6 | 0.47 | 2 | – |
| CVE-2026-109618 | PHP | Open source | Calif.io | 9.2 | 1.00 | 5 | – |
| CVE-2026-109619 | PHP | Open source | Calif.io | 9.2 | 1.00 | 5 | – |
| CVE-2026-61500 | Rejetto HTTP File Server | Plugins & small projects | Anthropic (Claude) | 9.3 | 0.64 | 140 | – |

"Days to KEV" counts from CVE publication to the date the CVE was added to KEV. The median is **9 days** for these 11, against **4 days** for all KEV 2026 entries. Ransomware use is known for 1 of the 11, against 20 of the 290 KEV 2026 entries.

## Q2 — Which sectors do the exploited vulnerabilities target?

![Sector mix](outputs/sector_mix.png)

| Sector | AI-found (BVI 2026) | Exploited (KEV 2026) | AI-found & exploited |
|---|---:|---:|---:|
| Hyperscalers | 340 (13.6%) | 49 (16.9%) | 2 (18%) |
| Large vendors (>$5bn) | 35 (1.4%) | 65 (22.4%) | 0 (0%) |
| Mid-market & small vendors | 268 (10.7%) | 133 (45.9%) | 2 (18%) |
| Open source | 1,689 (67.5%) | 33 (11.4%) | 6 (55%) |
| Plugins & small projects | 169 (6.8%) | 10 (3.4%) | 1 (9%) |
| **Total** | 2,501 | 290 | 11 |

What the table shows:
- **Exploitation in general falls mostly on commercial edge and enterprise products.** In KEV 2026 the mid-market vendors include Mitel, Ivanti, SonicWall, PaperCut, Citrix, Check Point and F5, and the large vendors include Cisco, Fortinet, Broadcom, Adobe and Palo Alto. These two groups also account for 15 of the 20 KEV 2026 entries with known ransomware use.
- **AI discovery falls mostly on open source.** The top five vendors are FFmpeg, Microsoft, the Linux kernel, Red Hat-packaged upstream OSS, and Mozilla. This fits with AI tools working best where source code is public, and with labs disclosing to maintainers who credit them.
- **The gap is large-vendor and mid-market closed-source products.** Mid-market and large vendors together make up 68% of KEV 2026 but only 12% of AI-found CVEs. Either AI tools are not yet being used against these products, or the findings are not being publicly credited in a way BVI can see.
- **Small n:** with only 11 CVEs, each one is about 9 percentage points. Read the third column as anecdotal. The supported finding is the contrast between the first two columns.

## Method

1. **`scripts/build_dataset.py`**
   - Keeps BVI rows with `year == 2026` and removes duplicates per CVE, merging the `lab`, `agent` and `model` values.
   - Opens only the matching CVE List records. The path comes straight from the ID: `cves/2026/{num[:-3]}xxx/{id}.json`.
   - Joins KEV on `cveID` and EPSS on `cve`.
   - The vendor key is KEV's `vendorProject` if the CVE is in KEV, otherwise the first vendor in the CNA `affected` list that is not a placeholder. It is lowercased.
2. **`data/sector_map.csv`**: the hand-curated vendor → sector table, with a `basis` column giving the reason for each. The full rules, assumptions and known weak spots are in **[docs/SECTOR_MAPPING.md](docs/SECTOR_MAPPING.md)**.
   - **Hyperscalers:** Google, Amazon, Meta, Apple, plus their subsidiaries (GitHub, Claris, Go modules) and **Microsoft**, which I added to the list.
   - **Large vendors:** company or parent with revenue above $5bn.
   - **Mid-market & small vendors:** any company with revenue below $5bn, or where revenue is unclear (the user's rule). This includes open-core startups that sell the product.
   - **Open source:** community, foundation, government or research projects, and widely used libraries.
   - **Plugins & small projects:** CMS extensions, single-maintainer or niche apps, and the leftover tail.
   - **Red Hat:** RHEL, Hardened Images and "Red Hat build of X" are treated as upstream open source. Other Red Hat products go to Large vendors (IBM).
   - **Coverage:** every KEV 2026 vendor and every BVI vendor with 3 or more CVEs is mapped by hand, and the script stops with an error if any are missing. Only 73 of the 2,501 BVI CVEs (2.9%) use the fallback rules: a name containing "foundation" or "project" → Open source (17), anything else → Plugins & small projects (56).
3. **`scripts/analyze.py`**: assigns sectors, builds the tables and charts, and writes `outputs/summary.json`.

**To reproduce:**
```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/build_dataset.py && .venv/bin/python scripts/analyze.py
```

**Checks:**
- Assertions in the scripts: 2,501 / 2,496 / 290 / 11 counts, a unique vendor key per map row, no CVE without a sector, and no unmapped KEV or high-count vendor.
- A clean rebuild of `outputs/` gives byte-identical CSV and JSON files.
- All 11 overlap rows and 10 random BVI rows were checked by hand.

## Caveats

- **Discovery ≠ exploitation tooling.** As noted above, nothing here says AI was used to exploit anything.
- **KEV is only a lower bound on exploitation.** It lists only exploitation that CISA has confirmed, and it leans toward products US federal agencies use. Adding VulnCheck KEV would increase coverage.
- **BVI only counts AI findings that are publicly credited.** AI-found bugs reported without credit, and closed-source vendors' internal AI findings, are not in it. This probably explains part of the small Large-vendor share.
- **Revenue figures are approximate.** The figures in `basis` are approximate public numbers recalled while building the map, not freshly checked against filings. Borderline cases (Atlassian ~$5.2bn, Fortinet ~$6bn, Citrix/Cloud Software Group, Anthropic) could move between Large and Mid-market.
- **Microsoft is in Hyperscalers.** Moving it to Large vendors would change Hyperscalers to 71 BVI / 16 KEV and move CVE-2026-33824 to Large vendors. Large vendors would then have 1 of the 11.
- **Vendor names are inconsistent.** For example, "rocket.chat" vs "rocketchat", and "apache" vs "apache software foundation" are each mapped separately. Multi-vendor CVEs (32) use only the first vendor.
- **The 5 BVI CVEs without CVE List records** are classified from the BVI row alone (vendor `n/a` → Plugins & small projects). None of them is in KEV.

## Next steps (not done)
- Compare against the sector mix of *all* 2026 CVEs. That needs vendor classification for about 119k records, so it would have to be rule-based or use CPE data.
- Add the Anthropic CVD ledger and the VulnCheck tracker as other AI-found sources. They match KEV on 0 and 4 CVEs respectively.
- Look up EPSS on the day before each KEV addition, and track time-to-exploit for AI-found CVEs.
