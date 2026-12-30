"""Assign sectors, answer Q1/Q2, and draw charts.

Reads outputs/bvi_2026_enriched.csv, outputs/kev_2026.csv, data/sector_map.csv.
Writes tables + PNGs to outputs/ and a machine-readable outputs/summary.json.
"""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "outputs"
CVELIST_2026 = ROOT / "cvelistV5" / "cves" / "2026"

SECTORS = [
    "Hyperscalers",
    "Large vendors",
    "Mid-market & small vendors",
    "Open source",
    "Plugins & small projects",
]
# Reference palette, categorical slots 1-5 (light mode), validated for adjacent pairs.
COLORS = dict(zip(SECTORS, ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"]))
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"

RH_OSS_PREFIXES = ("red hat enterprise linux", "red hat hardened images", "red hat build of")
FOUNDATION_WORDS = ("foundation", "project", "-project", "community")
MANUAL_MIN_COUNT = 3  # every BVI vendor with >= this many CVEs must be hand-mapped


def assign_sector(df: pd.DataFrame, smap: pd.DataFrame, product_col: str) -> pd.DataFrame:
    m = smap.set_index("vendor_key")
    df = df.copy()
    df["sector"] = df["vendor_key"].map(m["sector"])
    df["sector_basis"] = df["vendor_key"].map(m["basis"])
    df["sector_source"] = np.where(df["sector"].notna(), "manual", None)

    # Red Hat: RHEL / hardened images / "build of X" => upstream OSS; other Red Hat products => IBM.
    rh = (df["vendor_key"] == "red hat") & ~df[product_col].fillna("").str.lower().str.startswith(RH_OSS_PREFIXES)
    df.loc[rh, "sector"] = "Large vendors"
    df.loc[rh, "sector_basis"] = "Red Hat own product (IBM, rev ~$62bn)"

    # Rule-based tail for anything not hand-mapped.
    tail = df["sector"].isna()
    is_found = df["vendor_key"].str.contains("|".join(FOUNDATION_WORDS), regex=True)
    df.loc[tail & is_found, ["sector", "sector_basis"]] = ["Open source", "rule: foundation/project name"]
    df.loc[tail & ~is_found, ["sector", "sector_basis"]] = [
        "Plugins & small projects",
        "rule: low-count vendor, catch-all",
    ]
    df.loc[tail, "sector_source"] = "rule"
    assert df["sector"].isin(SECTORS).all(), df.loc[~df["sector"].isin(SECTORS), "vendor_key"].unique()
    return df


def sector_counts(df: pd.DataFrame) -> pd.Series:
    return df["sector"].value_counts().reindex(SECTORS, fill_value=0)


def count_2026_records():
    """Count published / rejected CVE-2026 records (cheap: reads only the head of each file)."""
    cache = OUT / "cve2026_state_counts.json"
    if cache.exists():
        return json.loads(cache.read_text())
    counts = {"PUBLISHED": 0, "REJECTED": 0, "OTHER": 0}
    for p in CVELIST_2026.glob("*/CVE-2026-*.json"):
        head = p.read_text()[:600]
        if '"state": "PUBLISHED"' in head or '"state":"PUBLISHED"' in head:
            counts["PUBLISHED"] += 1
        elif "REJECTED" in head:
            counts["REJECTED"] += 1
        else:
            counts["OTHER"] += 1
    cache.write_text(json.dumps(counts))
    return counts


def chart_sectors(groups: dict, path: Path):
    labels = list(groups)
    fig, ax = plt.subplots(figsize=(10, 3.6), dpi=150)
    for i, name in enumerate(labels):
        counts = groups[name]
        total = counts.sum()
        left = 0.0
        for s in SECTORS:
            share = counts[s] / total
            if share == 0:
                continue
            ax.barh(i, share, left=left, height=0.6, color=COLORS[s], edgecolor="white", linewidth=2)
            if share >= 0.07:
                ax.text(left + share / 2, i, f"{share:.0%}\n({counts[s]})", ha="center", va="center",
                        fontsize=8, color=TEXT)
            left += share
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels([f"{n}\n(n={groups[n].sum():,})" for n in labels], fontsize=9, color=TEXT)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.tick_params(colors=TEXT2, labelsize=8)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title("Sector mix: what AI finds vs what gets exploited (2026 CVEs)", loc="left",
                 fontsize=11, color=TEXT)
    handles = [plt.Rectangle((0, 0), 1, 1, color=COLORS[s]) for s in SECTORS]
    ax.legend(handles, SECTORS, ncol=5, loc="upper center", bbox_to_anchor=(0.5, -0.12),
              frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_epss(bvi: pd.DataFrame, path: Path):
    d = bvi.dropna(subset=["epss"])
    rows = [("AI-found, not in KEV", d[~d["in_kev"]]), ("AI-found, in KEV", d[d["in_kev"]])]
    fig, ax = plt.subplots(figsize=(10, 2.8), dpi=150)
    rng = np.random.default_rng(0)
    for i, (name, sub) in enumerate(rows):
        y = i + rng.uniform(-0.18, 0.18, len(sub))
        ax.scatter(sub["epss"], y, s=14 if i == 0 else 40, color="#257de0", alpha=0.25 if i == 0 else 0.9,
                   edgecolor="white", linewidth=0.5)
        med = sub["epss"].median()
        ax.plot([med, med], [i - 0.3, i + 0.3], color=TEXT, linewidth=2)
        ax.text(med, i + 0.36, f"median {med:.3f}", ha="center", va="top", fontsize=8, color=TEXT)
    ax.set_xscale("log")
    ax.set_yticks([0, 1])
    ax.set_yticklabels([f"{n}\n(n={len(s):,})" for n, s in rows], fontsize=9, color=TEXT)
    ax.set_xlabel("EPSS score, 2026-12-30 (log scale)", fontsize=9, color=TEXT2)
    ax.tick_params(colors=TEXT2, labelsize=8)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_title("EPSS of AI-found CVEs: exploited vs not", loc="left", fontsize=11, color=TEXT)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def top_cwes(series: pd.Series, n=10) -> pd.Series:
    s = series.fillna("").str.split(r";\s*").explode()
    s = s[s.str.startswith("CWE-")]
    vc = s.value_counts()
    return vc if n is None else vc.head(n)


def main():
    # keep_default_na=False: the literal vendor key "n/a" must not become NaN
    smap = pd.read_csv(ROOT / "data" / "sector_map.csv", keep_default_na=False)
    assert smap["vendor_key"].is_unique, smap[smap["vendor_key"].duplicated()]
    bvi = pd.read_csv(OUT / "bvi_2026_enriched.csv")
    kev = pd.read_csv(OUT / "kev_2026.csv")
    for d in (bvi, kev):
        d["vendor_key"] = d["vendor_key"].fillna("n/a")

    # Fail loudly if any KEV vendor or high-count BVI vendor lacks a manual mapping.
    mapped = set(smap["vendor_key"])
    kev_unmapped = sorted(set(kev["vendor_key"]) - mapped)
    vc = bvi["vendor_key"].value_counts()
    bvi_unmapped = sorted(set(vc[vc >= MANUAL_MIN_COUNT].index) - mapped)
    assert not kev_unmapped, f"KEV vendors missing from sector_map: {kev_unmapped}"
    assert not bvi_unmapped, f"BVI vendors (>= {MANUAL_MIN_COUNT} CVEs) missing from sector_map: {bvi_unmapped}"

    bvi["product_for_sector"] = bvi["kev_product"].fillna(bvi["product"])
    bvi = assign_sector(bvi, smap, "product_for_sector")
    kev = assign_sector(kev, smap, "kev_product")
    both = bvi[bvi["in_kev"]].copy()
    assert len(both) == 11

    # ---- Q1
    state = count_2026_records()
    n_bvi_rec = int(bvi["in_cvelist"].sum())
    q1 = {
        "bvi_2026_cves": len(bvi),
        "bvi_2026_with_record": n_bvi_rec,
        "bvi_in_kev": len(both),
        "bvi_kev_rate": len(both) / len(bvi),
        "all_2026_published": state["PUBLISHED"],
        "all_2026_rejected": state["REJECTED"],
        "kev_2026": len(kev),
        "kev_rate_all_2026": len(kev) / state["PUBLISHED"],
        "bvi_share_of_kev_2026": len(both) / len(kev),
        "bvi_share_of_all_2026": len(bvi) / state["PUBLISHED"],
    }
    q1["exploitation_rate_ratio"] = q1["bvi_kev_rate"] / q1["kev_rate_all_2026"]

    labs = both["labs"].str.split("; ").explode().value_counts()
    agents = both["agents"].str.split("; ").explode().value_counts()

    # ---- Q2
    groups = {
        "All AI-found (BVI 2026)": sector_counts(bvi),
        "All exploited (KEV 2026)": sector_counts(kev),
        "AI-found & exploited": sector_counts(both),
    }
    dist = pd.DataFrame(groups)
    for c in list(dist.columns):
        dist[f"{c} %"] = (dist[c] / dist[c].sum() * 100).round(1)
    dist.index.name = "sector"
    dist.to_csv(OUT / "sector_distribution.csv")

    # ---- the 11
    both["days_published_to_kev"] = (
        pd.to_datetime(both["kev_date_added"]) - pd.to_datetime(both["date_published"])
    ).dt.days
    kev["days_published_to_kev"] = (
        pd.to_datetime(kev["kev_date_added"]) - pd.to_datetime(kev["date_published"])
    ).dt.days
    cols = ["cve", "kev_vendor", "kev_product", "sector", "sector_basis", "labs", "agents", "record_cwes",
            "cvss_score", "epss", "epss_pct", "date_published", "kev_date_added", "days_published_to_kev",
            "kev_ransomware"]
    both[cols].sort_values("sector").to_csv(OUT / "bvi_kev_overlap.csv", index=False)

    # sector-labelled full tables
    bvi.to_csv(OUT / "bvi_2026_with_sector.csv", index=False)
    kev.to_csv(OUT / "kev_2026_with_sector.csv", index=False)

    # ---- extras
    cwe = pd.DataFrame({
        # both columns use KEV's own CWE field so they are comparable
        "AI-found & exploited": top_cwes(kev.loc[kev["in_bvi"], "kev_cwes"], n=None),
        "All exploited (KEV 2026)": top_cwes(kev["kev_cwes"]),
    }).fillna(0).astype(int).sort_values("All exploited (KEV 2026)", ascending=False)
    cwe.index.name = "cwe"
    cwe.to_csv(OUT / "cwe_top.csv")

    epss_cmp = bvi.groupby("in_kev")["epss"].describe()[["count", "50%", "mean"]]
    sector_src = bvi["sector_source"].value_counts().to_dict()

    summary = {
        "q1": q1,
        "labs_in_overlap": labs.to_dict(),
        "agents_in_overlap": agents.to_dict(),
        "sector_distribution": dist.reset_index().to_dict(orient="records"),
        "ransomware_known_overlap": int((both["kev_ransomware"] == "Known").sum()),
        "ransomware_known_kev2026": int((kev["kev_ransomware"] == "Known").sum()),
        "median_days_to_kev_overlap": float(both["days_published_to_kev"].median()),
        "median_days_to_kev_kev2026": float(kev["days_published_to_kev"].median()),
        "epss_median_bvi_in_kev": float(epss_cmp.loc[True, "50%"]),
        "epss_median_bvi_not_kev": float(epss_cmp.loc[False, "50%"]),
        "epss_median_kev2026": float(kev["epss"].median()),
        "bvi_sector_source": sector_src,
        "bvi_rule_sector_counts": bvi[bvi["sector_source"] == "rule"]["sector"].value_counts().to_dict(),
        "microsoft_effect": {
            "bvi_microsoft": int((bvi["vendor_key"] == "microsoft").sum()),
            "kev_microsoft": int((kev["vendor_key"] == "microsoft").sum()),
        },
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=float))

    chart_sectors(groups, OUT / "sector_mix.png")
    chart_epss(bvi, OUT / "epss_strip.png")

    print(json.dumps(q1, indent=2))
    print(dist.to_string())
    print(both[["cve", "kev_vendor", "sector", "labs", "days_published_to_kev", "kev_ransomware"]].to_string(index=False))
    print("rule-assigned BVI:", sector_src)


if __name__ == "__main__":
    main()
