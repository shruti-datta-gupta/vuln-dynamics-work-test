"""Build the joined 2026 dataset: BVI (AI-found CVEs) + CVE List V5 + CISA KEV + EPSS.

Outputs:
  outputs/bvi_2026_enriched.csv  one row per distinct BVI 2026 CVE
  outputs/kev_2026.csv           all KEV entries with a CVE-2026-* ID (baseline)
"""
import csv
import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BVI_CSV = ROOT / "bvi-cve-ledger-2026-12-30.csv"
KEV_JSON = ROOT / "known_exploited_vulnerabilities.json"
CVELIST = ROOT / "cvelistV5" / "cves"
EPSS_GZ = ROOT / "epss_scores" / "2026" / "epss_scores-2026-12-30.csv.gz"
OUT = ROOT / "outputs"

SEV_ORDER = ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]


def record_path(cve_id: str) -> Path:
    _, year, num = cve_id.split("-")
    return CVELIST / year / f"{num[:-3]}xxx" / f"{cve_id}.json"


def first_severity(metrics):
    """Return (version, baseScore, baseSeverity) from the first CVSS block found."""
    for m in metrics or []:
        for key in SEV_ORDER:
            if key in m:
                d = m[key]
                return key, d.get("baseScore"), d.get("baseSeverity")
    return None, None, None


def parse_record(cve_id: str) -> dict:
    p = record_path(cve_id)
    if not p.exists():
        return {"in_cvelist": False}
    rec = json.loads(p.read_text())
    meta = rec.get("cveMetadata", {})
    cna = rec.get("containers", {}).get("cna", {})
    adps = rec.get("containers", {}).get("adp", []) or []

    affected = cna.get("affected", []) or []
    vendors, products = [], []
    for a in affected:
        v = (a.get("vendor") or "").strip()
        pr = (a.get("product") or "").strip()
        if v and v not in vendors:
            vendors.append(v)
        if pr and pr not in products:
            products.append(pr)
    # primary vendor = first one that is not a placeholder
    primary = next((v for v in vendors if v.lower() not in ("n/a", "unknown", "")), vendors[0] if vendors else "")
    primary_product = ""
    for a in affected:
        if (a.get("vendor") or "").strip() == primary:
            primary_product = (a.get("product") or "").strip()
            break

    cwes = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            if d.get("cweId") and d["cweId"] not in cwes:
                cwes.append(d["cweId"])

    sev_src, (ver, score, sev) = "cna", first_severity(cna.get("metrics"))
    if score is None:
        for adp in adps:
            ver, score, sev = first_severity(adp.get("metrics"))
            if score is not None:
                sev_src = adp.get("providerMetadata", {}).get("shortName", "adp")
                break
    if score is None:
        sev_src = None

    # GitHub owner from references, used for rule-based sector fallback
    gh_owner = ""
    for r in cna.get("references", []) or []:
        url = r.get("url", "")
        if "github.com/" in url:
            parts = url.split("github.com/")[1].split("/")
            if parts and parts[0]:
                gh_owner = parts[0].lower()
                break

    return {
        "in_cvelist": True,
        "assigner": meta.get("assignerShortName", ""),
        "date_published": (meta.get("datePublished") or "")[:10],
        "vendor": primary,
        "product": primary_product,
        "all_vendors": "; ".join(vendors),
        "all_products": "; ".join(products[:5]),
        "record_cwes": "; ".join(cwes),
        "cvss_version": ver,
        "cvss_score": score,
        "cvss_severity": sev,
        "cvss_from": sev_src,
        "github_owner": gh_owner,
    }


def load_bvi_2026():
    by_cve = {}
    with open(BVI_CSV, newline="") as f:
        for r in csv.DictReader(f):
            if r["year"] != "2026":
                continue
            c = r["cve"]
            if c not in by_cve:
                by_cve[c] = {
                    "cve": c,
                    "bvi_cwe": r["cwe"],
                    "bvi_cwe_name": r["cwe_name"],
                    "bvi_cvss": r["cvss"],
                    "bvi_disclosed": r["disclosed"],
                    "labs": [],
                    "agents": [],
                    "models": [],
                    "bvi_rows": 0,
                }
            row = by_cve[c]
            row["bvi_rows"] += 1
            for key, field in (("labs", "lab"), ("agents", "agent"), ("models", "model")):
                val = r[field].strip()
                if val and val not in row[key]:
                    row[key].append(val)
    for row in by_cve.values():
        for key in ("labs", "agents", "models"):
            row[key] = "; ".join(row[key])
    return by_cve


def load_epss(wanted: set) -> dict:
    out = {}
    with gzip.open(EPSS_GZ, "rt") as f:
        for line in f:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            cve, epss, pct = line.rstrip("\n").split(",")
            if cve in wanted:
                out[cve] = (float(epss), float(pct))
    return out


def write_csv(path: Path, rows: list):
    fields = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    OUT.mkdir(exist_ok=True)
    bvi = load_bvi_2026()
    kev_all = json.loads(KEV_JSON.read_text())["vulnerabilities"]
    kev = {k["cveID"]: k for k in kev_all if k["cveID"].startswith("CVE-2026-")}
    epss = load_epss(set(bvi) | set(kev))

    bvi_rows = []
    for c in sorted(bvi, key=lambda x: int(x.split("-")[2])):
        row = dict(bvi[c])
        row.update(parse_record(c))
        k = kev.get(c)
        row["in_kev"] = k is not None
        row["kev_vendor"] = k["vendorProject"] if k else ""
        row["kev_product"] = k["product"] if k else ""
        row["kev_date_added"] = k["dateAdded"] if k else ""
        row["kev_ransomware"] = k["knownRansomwareCampaignUse"] if k else ""
        e = epss.get(c)
        row["epss"], row["epss_pct"] = (e if e else (None, None))
        # vendor key: KEV vendor wins when present
        row["vendor_key"] = (row["kev_vendor"] or row.get("vendor") or "n/a").strip().lower()
        bvi_rows.append(row)

    kev_rows = []
    for c in sorted(kev, key=lambda x: int(x.split("-")[2])):
        k = kev[c]
        rec = parse_record(c)
        e = epss.get(c)
        kev_rows.append({
            "cve": c,
            "kev_vendor": k["vendorProject"],
            "kev_product": k["product"],
            "vulnerability_name": k["vulnerabilityName"],
            "kev_date_added": k["dateAdded"],
            "kev_ransomware": k["knownRansomwareCampaignUse"],
            "kev_cwes": "; ".join(k.get("cwes") or []),
            "date_published": rec.get("date_published", ""),
            "cvss_score": rec.get("cvss_score"),
            "cvss_severity": rec.get("cvss_severity"),
            "epss": e[0] if e else None,
            "epss_pct": e[1] if e else None,
            "in_bvi": c in bvi,
            "vendor_key": k["vendorProject"].strip().lower(),
        })

    write_csv(OUT / "bvi_2026_enriched.csv", bvi_rows)
    write_csv(OUT / "kev_2026.csv", kev_rows)

    n_bvi = len(bvi_rows)
    n_rec = sum(r["in_cvelist"] for r in bvi_rows)
    n_both = sum(r["in_kev"] for r in bvi_rows)
    print(f"BVI 2026 CVEs: {n_bvi} | with CVE record: {n_rec} | in KEV: {n_both} | KEV 2026: {len(kev_rows)}")
    print("missing records:", [r["cve"] for r in bvi_rows if not r["in_cvelist"]])
    assert n_bvi == 2501, n_bvi
    assert n_rec == 2496, n_rec
    assert len(kev_rows) == 290, len(kev_rows)
    assert n_both == 11, n_both


if __name__ == "__main__":
    main()
