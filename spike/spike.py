"""T01 throwaway data spike: downloads CVE List V5, KEV, EPSS, CWE and measures them.
Usage: python spike/spike.py --data-dir <cache dir outside the repo>  → writes docs/spike-report.md.
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import io
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET  # noqa: S405 - MITRE's official CWE file, no external entities
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
REPORT = REPO / "docs" / "spike-report.md"
GEN_START, GEN_END = "<!-- generated:start -->", "<!-- generated:end -->"

SOURCES = {
    "kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss.csv.gz": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "cwec.xml.zip": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "deltaLog.json": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json",
}
RELEASE_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"

TIERS = {
    "a": ["CWE-89", "CWE-79", "CWE-22"],
    "b": ["CWE-78", "CWE-77", "CWE-287", "CWE-639", "CWE-862"],
    "c": ["CWE-918", "CWE-502", "CWE-917", "CWE-787", "CWE-120", "CWE-125", "CWE-416"],
}
ENGINES = {
    "sqli": ["CWE-89"],
    "xss": ["CWE-79"],
    "traversal": ["CWE-22"],
    "cmdi": ["CWE-78", "CWE-77"],
    "auth-idor": ["CWE-287", "CWE-639", "CWE-862"],
    "ssrf": ["CWE-918"],
    "deserialization": ["CWE-502", "CWE-917"],
    "memory-overflow": ["CWE-787", "CWE-120", "CWE-125"],
    "uaf": ["CWE-416"],
}
CWE_RE = re.compile(r"^CWE-\d+$")
TAG_RE = re.compile(r"<[^>]+>")
NOT_ADVISORY_HOSTS = ("exploit-db.com", "packetstormsecurity", "seclists.org", "github.com")


# ---------------------------------------------------------------- download


def fetch(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    print(f"downloading {url}", file=sys.stderr)
    req = urllib.request.Request(url, headers={"User-Agent": "cvepic-spike"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=600) as r, open(dest, "wb") as f:  # noqa: S310
        while chunk := r.read(1 << 20):
            f.write(chunk)
    return dest


def fetch_all(data: Path) -> tuple[Path, str]:
    for name, url in SOURCES.items():
        fetch(url, data / name)
    req = urllib.request.Request(RELEASE_API, headers={"User-Agent": "cvepic-spike"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        release = json.load(r)
    asset = next(a for a in release["assets"] if "all_CVEs" in a["name"])
    baseline = data / "all_CVEs.zip.zip"
    fetch(asset["browser_download_url"], baseline)
    return baseline, asset["name"]


def open_inner_zip(baseline: Path, data: Path) -> zipfile.ZipFile:
    """The release asset is a zip holding one zip; unpack the outer layer once."""
    inner = data / "cves_inner.zip"
    if not inner.exists():
        with zipfile.ZipFile(baseline) as outer:
            names = outer.namelist()
            if len(names) == 1 and names[0].endswith(".zip"):
                with outer.open(names[0]) as src, open(inner, "wb") as dst:
                    while chunk := src.read(1 << 20):
                        dst.write(chunk)
            else:
                return zipfile.ZipFile(baseline)
    return zipfile.ZipFile(inner)


# ---------------------------------------------------------------- CWE


def load_cwe(path: Path):
    """Return (names, parents, usage) for weaknesses; parents from ChildOf in view 1000."""
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read(z.namelist()[0]))  # noqa: S314
    ns = {"c": root.tag.split("}")[0].strip("{")}
    names, parents, usage = {}, collections.defaultdict(set), {}
    version = root.get("Version")
    for w in root.iterfind(".//c:Weaknesses/c:Weakness", ns):
        cid = f"CWE-{w.get('ID')}"
        names[cid] = w.get("Name")
        for rel in w.iterfind("c:Related_Weaknesses/c:Related_Weakness", ns):
            if rel.get("Nature") == "ChildOf" and rel.get("View_ID") == "1000":
                parents[cid].add(f"CWE-{rel.get('CWE_ID')}")
        u = w.find("c:Mapping_Notes/c:Usage", ns)
        usage[cid] = u.text.strip() if u is not None and u.text else "Unknown"
    for tag in ("Categories/c:Category", "Views/c:View"):
        for el in root.iterfind(f".//c:{tag}", ns):
            cid = f"CWE-{el.get('ID')}"
            names[cid] = el.get("Name")
            u = el.find("c:Mapping_Notes/c:Usage", ns)
            usage[cid] = u.text.strip() if u is not None and u.text else "Prohibited"
    return names, parents, usage, version


def ancestors(cwe: str, parents) -> set[str]:
    seen, stack = set(), [cwe]
    while stack:
        for p in parents.get(stack.pop(), ()):
            if p not in seen:
                seen.add(p)
                stack.append(p)
    return seen


# ---------------------------------------------------------------- record helpers


def text(s: str | None) -> str:
    return " ".join(TAG_RE.sub(" ", s or "").split())


def cwes_of(container: dict) -> tuple[list[str], list[str]]:
    ids, texts = [], []
    for pt in container.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            cid = (d.get("cweId") or "").strip()
            if CWE_RE.match(cid):
                ids.append(cid)
            else:
                texts.append(d.get("description") or "")
    return ids, texts


def cvss_of(container: dict):
    for m in container.get("metrics", []) or []:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            if key in m and isinstance(m[key], dict) and "baseScore" in m[key]:
                c = m[key]
                return key, {
                    "score": c.get("baseScore"),
                    "severity": c.get("baseSeverity"),
                    "vector": c.get("vectorString"),
                }
    return None, None


def norm_vendor(v: str) -> str:
    v = v.lower().strip()
    v = re.sub(r"[.,]", "", v)
    v = re.sub(r"\b(inc|incorporated|corp|corporation|co|ltd|llc|gmbh|ag|limited|sa)\b", "", v)
    return re.sub(r"[\s_\-]+", "", v)


def trimmed(rec: dict, kev: dict, epss: dict) -> dict:
    meta = rec.get("cveMetadata", {})
    cna = rec.get("containers", {}).get("cna", {})
    adp = rec.get("containers", {}).get("adp", []) or []
    cid = meta.get("cveId")
    desc = next((d.get("value") for d in cna.get("descriptions", []) or []
                 if (d.get("lang") or "").startswith("en")), "")
    _, cvss = cvss_of(cna)
    src = "cna"
    if not cvss:
        for a in adp:
            _, cvss = cvss_of(a)
            if cvss:
                src = "adp"
                break
    cwe = cwes_of(cna)[0] or [c for a in adp for c in cwes_of(a)[0]]
    affected = []
    for a in cna.get("affected", []) or []:
        vers = [v.get("version") for v in a.get("versions", []) or [] if v.get("version")]
        affected.append({"vendor": (a.get("vendor") or "").lower().strip(),
                         "product": (a.get("product") or "").lower().strip(),
                         "versions": ", ".join(vers[:5])})
    out = {
        "schemaVersion": 1,
        "id": cid,
        "title": text(cna.get("title")) or text(desc)[:120],
        "description": text(desc),
        "published": (meta.get("datePublished") or "")[:10],
        "updated": (meta.get("dateUpdated") or "")[:10],
        "state": meta.get("state"),
        "cvss": dict(cvss, source=src) if cvss else None,
        "cwe": sorted(set(cwe)),
        "affected": affected,
        "kev": kev.get(cid),
        "epss": epss.get(cid),
        "engine": None,
        "featured": False,
        "references": [r["url"] for r in cna.get("references", []) or []
                       if str(r.get("url", "")).startswith("https://")],
    }
    return out


def index_entry(t: dict) -> dict:
    return {
        "id": t["id"],
        "t": t["title"][:80],
        "v": t["affected"][0]["vendor"] if t["affected"] else "",
        "s": (t["cvss"] or {}).get("severity"),
        "k": 1 if t["kev"] else 0,
    }


def dumps(o) -> bytes:
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode()


# ---------------------------------------------------------------- analysis


def pct(n: int, d: int) -> str:
    return f"{(100 * n / d):.1f}%" if d else "n/a"


def mb(n: float) -> str:
    return f"{n / 1e6:,.1f} MB"


def table(headers, rows) -> str:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def analyse(data: Path):
    baseline, asset_name = fetch_all(data)
    names, parents, usage, cwe_version = load_cwe(data / "cwec.xml.zip")

    kev_doc = json.loads((data / "kev.json").read_text(encoding="utf-8"))
    kev = {v["cveID"]: {"added": v["dateAdded"], "due": v["dueDate"]}
           for v in kev_doc["vulnerabilities"]}
    kev_cwes = {v["cveID"]: v.get("cwes") or [] for v in kev_doc["vulnerabilities"]}

    epss, epss_header = {}, ""
    with gzip.open(data / "epss.csv.gz", "rt", encoding="utf-8") as f:
        epss_header = f.readline().strip()
        for row in csv.DictReader(f):
            epss[row["cve"]] = {"score": float(row["epss"]), "percentile": float(row["percentile"])}

    by_year = collections.Counter()
    by_state = collections.Counter()
    raw_bytes = 0
    shards = collections.defaultdict(list)
    index = collections.defaultdict(list)
    has_cwe = cna_cwe = text_only = discouraged_only = 0
    cwe_counts = collections.Counter()
    direct = collections.Counter()
    via_parent = collections.Counter()
    eng_direct = collections.Counter()
    eng_parent = collections.Counter()
    cvss_src = collections.Counter()
    cvss_ver = collections.Counter()
    vendors_raw = collections.Counter()
    vendor_groups = collections.defaultdict(collections.Counter)
    kev_found = 0
    kev_by_cwe = collections.Counter()
    epss_hits = 0
    published_n = 0
    candidates = collections.defaultdict(list)
    tier_sets = {"a": set(TIERS["a"])}
    tier_sets["b"] = tier_sets["a"] | set(TIERS["b"])
    tier_sets["c"] = tier_sets["b"] | set(TIERS["c"])
    latest_updated = ""

    zf = open_inner_zip(baseline, data)
    for info in zf.infolist():
        if not info.filename.endswith(".json") or "/CVE-" not in info.filename:
            continue
        raw_bytes += info.file_size
        rec = json.loads(zf.read(info))
        meta = rec.get("cveMetadata", {})
        cid, state = meta.get("cveId", ""), meta.get("state", "?")
        year = cid.split("-")[1] if cid.count("-") == 2 else "?"
        by_year[year] += 1
        by_state[state] += 1
        latest_updated = max(latest_updated, meta.get("dateUpdated") or "")
        t = trimmed(rec, kev, epss)
        num = int(cid.split("-")[2]) if year != "?" else 0
        shards[(year, num // 1000)].append(t)
        index[year].append(index_entry(t))
        if state != "PUBLISHED":
            continue
        published_n += 1
        cna = rec.get("containers", {}).get("cna", {})
        adp = rec.get("containers", {}).get("adp", []) or []
        ids_cna, texts = cwes_of(cna)
        ids = set(ids_cna) | {c for a in adp for c in cwes_of(a)[0]}
        if ids_cna:
            cna_cwe += 1
        if ids:
            has_cwe += 1
            cwe_counts.update(ids)
            if all(usage.get(c, "Unknown") in ("Prohibited", "Discouraged") for c in ids):
                discouraged_only += 1
        elif any(texts):
            text_only += 1
        anc = set(ids)
        for c in ids:
            anc |= ancestors(c, parents)
        for tier, s in tier_sets.items():
            if ids & s:
                direct[tier] += 1
            if anc & s:
                via_parent[tier] += 1
        for eng, cl in ENGINES.items():
            if ids & set(cl):
                eng_direct[eng] += 1
            if anc & set(cl):
                eng_parent[eng] += 1
        ver, _ = cvss_of(cna)
        if ver:
            cvss_src["CNA"] += 1
            cvss_ver[ver] += 1
        else:
            adp_ver = next((v for a in adp for v in [cvss_of(a)[0]] if v), None)
            if adp_ver:
                cvss_src["ADP only"] += 1
                cvss_ver[adp_ver + " (ADP)"] += 1
            else:
                cvss_src["none"] += 1
        seen_v = set()
        for a in cna.get("affected", []) or []:
            v = (a.get("vendor") or "").strip()
            if v and v.lower() not in ("n/a", "unknown", "") and v not in seen_v:
                seen_v.add(v)
                vendors_raw[v] += 1
                vendor_groups[norm_vendor(v)][v] += 1
        if cid in epss:
            epss_hits += 1
        if cid in kev:
            kev_found += 1
            for c in ids or {"(no CWE)"}:
                kev_by_cwe[c] += 1
            for eng in ("sqli", "xss", "traversal"):
                if ids & set(ENGINES[eng]):
                    advis = [r["url"] for r in cna.get("references", []) or []
                             if str(r.get("url", "")).startswith("https://")
                             and set(r.get("tags") or []) & {"vendor-advisory", "patch"}
                             and "exploit" not in (r.get("tags") or [])
                             and not any(h in r["url"] for h in NOT_ADVISORY_HOSTS)]
                    candidates[eng].append({
                        "id": cid, "title": t["title"][:90],
                        "vendor": t["affected"][0]["vendor"] if t["affected"] else "",
                        "cvss": (t["cvss"] or {}).get("score"), "advisories": advis,
                        "kev_added": kev[cid]["added"],
                        "desc_len": len(t["description"]),
                    })

    # sizes
    shard_raw = shard_gz = 0
    shard_sizes = []
    for recs in shards.values():
        b = dumps(recs)
        shard_raw += len(b)
        g = len(gzip.compress(b, 6))
        shard_gz += g
        shard_sizes.append((len(b), g))
    index_raw = index_gz = 0
    index_sizes = {}
    for y, entries in index.items():
        b = dumps(entries)
        index_raw += len(b)
        g = len(gzip.compress(b, 6))
        index_gz += g
        index_sizes[y] = (len(b), g)
    total_records = sum(by_state.values())

    # daily deltas from deltaLog
    delta = json.loads((data / "deltaLog.json").read_text(encoding="utf-8"))
    per_day_new = collections.defaultdict(set)
    per_day_upd = collections.defaultdict(set)
    for run in delta:
        day = run["fetchTime"][:10]
        for e in run.get("new", []) or []:
            per_day_new[day].add(e.get("cveId"))
        for e in run.get("updated", []) or []:
            per_day_upd[day].add(e.get("cveId"))
    days = sorted(set(per_day_new) | set(per_day_upd))
    full_days = days[1:-1]  # first and last day are partial

    return dict(
        asset_name=asset_name, cwe_version=cwe_version, epss_header=epss_header,
        kev_version=kev_doc.get("catalogVersion"), kev_total=len(kev),
        latest_updated=latest_updated,
        by_year=by_year, by_state=by_state, total_records=total_records, published_n=published_n,
        raw_bytes=raw_bytes, shard_raw=shard_raw, shard_gz=shard_gz, shard_count=len(shards),
        shard_sizes=shard_sizes, index_raw=index_raw, index_gz=index_gz, index_sizes=index_sizes,
        has_cwe=has_cwe, cna_cwe=cna_cwe, text_only=text_only, discouraged_only=discouraged_only,
        cwe_counts=cwe_counts, names=names, usage=usage, direct=direct, via_parent=via_parent,
        eng_direct=eng_direct, eng_parent=eng_parent, cvss_src=cvss_src, cvss_ver=cvss_ver,
        vendors_raw=vendors_raw, vendor_groups=vendor_groups, kev_found=kev_found,
        kev_by_cwe=kev_by_cwe, kev_cwes=kev_cwes, epss_n=len(epss), epss_hits=epss_hits,
        per_day_new=per_day_new, per_day_upd=per_day_upd, full_days=full_days,
        candidates=candidates,
    )


# ---------------------------------------------------------------- report


def render(r: dict) -> str:
    P = r["published_n"]
    out = []
    out.append("## Data used\n")
    out.append(table(["Source", "Version / date"], [
        ["CVE List V5 baseline", f"`{r['asset_name']}` (newest record `dateUpdated` "
                                 f"{r['latest_updated'][:19]}Z)"],
        ["CISA KEV", f"catalog {r['kev_version']} ({r['kev_total']:,} entries)"],
        ["FIRST EPSS", f"`{r['epss_header']}` ({r['epss_n']:,} scores)"],
        ["MITRE CWE", f"CWE list v{r['cwe_version']}"],
        ["Report generated", dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")],
    ]))

    out.append("\n## 1. CVE records\n")
    out.append(f"Total records: **{r['total_records']:,}**\n")
    out.append(table(["State", "Count", "Share"],
                     [[s, f"{n:,}", pct(n, r["total_records"])]
                      for s, n in r["by_state"].most_common()]))
    out.append("\nBy year of the CVE ID (all states):\n")
    out.append(table(["Year", "Count"], [[y, f"{n:,}"] for y, n in sorted(r["by_year"].items())]))

    out.append("\n## 2. Size\n")
    biggest = max(r["shard_sizes"])
    out.append(table(["Measure", "Raw", "gzip"], [
        ["Raw CVE JSON 5 files (as published)", mb(r["raw_bytes"]), "—"],
        [f"Trimmed records (DESIGN §6) in {r['shard_count']:,} shards of ≤1000 IDs",
         mb(r["shard_raw"]), mb(r["shard_gz"])],
        ["Search index (`/data/index/{year}.json`: id, 80-char title, vendor, severity, KEV)",
         mb(r["index_raw"]), mb(r["index_gz"])],
        ["Largest single shard", mb(biggest[0]), mb(biggest[1])],
        ["Largest single year index", mb(max(v[0] for v in r["index_sizes"].values())),
         mb(max(v[1] for v in r["index_sizes"].values()))],
        ["**Shards + index total**", f"**{mb(r['shard_raw'] + r['index_raw'])}**",
         f"**{mb(r['shard_gz'] + r['index_gz'])}**"],
    ]))
    total = r["shard_raw"] + r["index_raw"]
    out.append(
        f"\nAgainst the 1 GB published-site limit: shards + index use "
        f"**{pct(total, 1e9)}** of it at raw size. GitHub Pages counts files as stored "
        "(it gzips responses itself but does not serve pre-gzipped files with "
        "`Content-Encoding`), so the raw figure is the one that counts against the limit; "
        "the gzip figure is what a learner downloads.\n")

    out.append("\n## 3. CWE coverage (PUBLISHED records only)\n")
    out.append(table(["Measure", "Count", "Share of published"], [
        ["Published records", f"{P:,}", "100%"],
        ["At least one CWE ID (CNA or ADP)", f"{r['has_cwe']:,}", pct(r["has_cwe"], P)],
        ["At least one CWE ID from the CNA", f"{r['cna_cwe']:,}", pct(r["cna_cwe"], P)],
        ["Problem type given as text only (e.g. \"NVD-CWE-noinfo\", \"n/a\")",
         f"{r['text_only']:,}", pct(r["text_only"], P)],
        ["CWE IDs present but all Discouraged/Prohibited for mapping "
         "(categories, views, \"Other\"-style pillars)",
         f"{r['discouraged_only']:,}", pct(r["discouraged_only"], P)],
    ]))
    out.append("\nTop 25 CWEs (records may count under several):\n")
    out.append(table(["#", "CWE", "Name", "Records", "Share", "MITRE mapping usage"], [
        [i + 1, c, r["names"].get(c, "?"), f"{n:,}", pct(n, P), r["usage"].get(c, "?")]
        for i, (c, n) in enumerate(r["cwe_counts"].most_common(25))]))

    out.append("\n## 4. Engine coverage (PUBLISHED records)\n")
    out.append("Direct = the record names that CWE. Via parents = the record's CWE, or any "
               "ancestor through `ChildOf` in CWE view 1000 (Research Concepts), is in the set.\n")
    labels = {"a": "(a) CWE-89, 79, 22",
              "b": "(b) (a) + 78/77, 287/639/862",
              "c": "(c) (b) + 918, 502/917, 787/120/125, 416"}
    out.append(table(["Engine set", "Direct", "Share", "Via parents", "Share"], [
        [labels[t], f"{r['direct'][t]:,}", pct(r["direct"][t], P),
         f"{r['via_parent'][t]:,}", pct(r["via_parent"][t], P)] for t in "abc"]))
    out.append("\nPer engine:\n")
    out.append(table(["Engine", "CWEs", "Direct", "Share", "Via parents", "Share"], [
        [e, ", ".join(ENGINES[e]), f"{r['eng_direct'][e]:,}", pct(r["eng_direct"][e], P),
         f"{r['eng_parent'][e]:,}", pct(r["eng_parent"][e], P)]
        for e in sorted(ENGINES, key=lambda e: -r["eng_direct"][e])]))

    out.append("\n## 5. CVSS (PUBLISHED records)\n")
    out.append("The CVE List carries CNA scores and ADP scores (mostly CISA-ADP). It does not "
               "carry NVD's own scores, so \"other\" below means ADP.\n")
    out.append(table(["Source", "Records", "Share"],
                     [[s, f"{n:,}", pct(n, P)] for s, n in r["cvss_src"].most_common()]))
    out.append("\nNewest CVSS version used per record:\n")
    out.append(table(["Version", "Records", "Share"],
                     [[v, f"{n:,}", pct(n, P)] for v, n in r["cvss_ver"].most_common()]))

    out.append("\n## 6. Vendor names (CNA `affected.vendor`, PUBLISHED)\n")
    groups = r["vendor_groups"]
    multi = sorted(((k, g) for k, g in groups.items() if len(g) > 1),
                   key=lambda kv: -sum(kv[1].values()))
    out.append(table(["Measure", "Count"], [
        ["Distinct raw vendor strings", f"{len(r['vendors_raw']):,}"],
        ["Distinct after simple normalising (lowercase, drop punctuation, Inc/Corp/Ltd…)",
         f"{len(groups):,}"],
        ["Normalised names with 2+ raw spellings", f"{len(multi):,}"],
    ]))
    out.append("\nExamples of one vendor written several ways (top 15 by records):\n")
    out.append(table(["Normalised", "Raw spellings (records)"], [
        [k, "; ".join(f"`{s}` ({n:,})" for s, n in g.most_common(6))] for k, g in multi[:15]]))
    top = sorted(groups.items(), key=lambda kv: -sum(kv[1].values()))[:100]
    out.append("\nTop 100 vendors (after normalising):\n")
    out.append(table(["#", "Vendor (most common spelling)", "Records", "Spellings"], [
        [i + 1, g.most_common(1)[0][0], f"{sum(g.values()):,}", len(g)]
        for i, (_, g) in enumerate(top)]))

    out.append("\n## 7. KEV and EPSS\n")
    out.append(table(["Measure", "Count", "Share"], [
        ["KEV catalog entries", f"{r['kev_total']:,}", ""],
        ["KEV entries found as PUBLISHED CVE records", f"{r['kev_found']:,}",
         pct(r["kev_found"], r["kev_total"])],
        ["EPSS scores in today's file", f"{r['epss_n']:,}", ""],
        ["PUBLISHED records with an EPSS score", f"{r['epss_hits']:,}", pct(r["epss_hits"], P)],
    ]))
    out.append("\nKEV CVEs per CWE (from the CVE records, top 20):\n")
    out.append(table(["CWE", "Name", "KEV CVEs"], [
        [c, r["names"].get(c, ""), f"{n:,}"] for c, n in r["kev_by_cwe"].most_common(20)]))

    out.append("\n## 8. Daily change rate (cvelistV5 `deltaLog.json`, last 30 days)\n")
    fd = r["full_days"]
    news = [len(r["per_day_new"][d]) for d in fd]
    upds = [len(r["per_day_upd"][d]) for d in fd]
    both = [len(r["per_day_new"][d] | r["per_day_upd"][d]) for d in fd]
    if fd:
        out.append(table(["Measure (unique CVE IDs per UTC day)", "Average", "Min", "Max"], [
            ["New", f"{sum(news) / len(fd):,.0f}", min(news), max(news)],
            ["Updated", f"{sum(upds) / len(fd):,.0f}", min(upds), max(upds)],
            ["New or updated", f"{sum(both) / len(fd):,.0f}", min(both), max(both)],
        ]))
        out.append(f"\nBased on {len(fd)} full days, {fd[0]} to {fd[-1]}.\n")

    out.append("\n## Raw data for section 10 (KEV CVEs per MVP engine)\n")
    out.append("Links are only CNA references tagged `vendor-advisory` or `patch`, `https://`, "
               "with known exploit/PoC hosts removed.\n")
    for eng in ("sqli", "xss", "traversal"):
        cands = sorted(r["candidates"][eng], key=lambda c: (-len(c["advisories"]), -c["desc_len"]))
        out.append(f"\n**{eng}**: {len(cands)} KEV CVEs. Top 8 by number of advisory links:\n")
        out.append(table(["CVE", "Vendor", "Title", "CVSS", "KEV added", "Advisory links"], [
            [c["id"], c["vendor"], c["title"].replace("|", "/"), c["cvss"], c["kev_added"],
             len(c["advisories"])] for c in cands[:8]]))
    return "\n".join(out) + "\n"


def write_report(generated: str, raw: dict, data: Path) -> None:
    head = (
        "# Data spike report (T01)\n\n"
        "Throwaway measurements of the real data, made by `spike/spike.py`. "
        "Sections 9 and 10 are written by hand from these numbers.\n\n"
    )
    tail = "\n## 9. Recommendation\n\n_TODO_\n\n## 10. Featured Room shortlist\n\n_TODO_\n"
    if REPORT.exists():
        old = REPORT.read_text(encoding="utf-8")
        if GEN_START in old and GEN_END in old:
            head = old.split(GEN_START)[0]
            tail = old.split(GEN_END)[1]
    REPORT.write_text(f"{head}{GEN_START}\n{generated}{GEN_END}{tail}", encoding="utf-8")
    # full candidate list goes next to the downloads, never into the repo
    (data / "candidates.json").write_text(json.dumps(raw, indent=1), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True, type=Path)
    a = ap.parse_args()
    a.data_dir.mkdir(parents=True, exist_ok=True)
    r = analyse(a.data_dir)
    write_report(render(r), dict(r["candidates"]), a.data_dir)
    print(f"wrote {REPORT}", file=sys.stderr)


if __name__ == "__main__":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
    main()
