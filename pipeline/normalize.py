"""Normalise one CVE JSON 5 record, plus KEV and EPSS, into a CVEpiC record (DESIGN §6, §16).

- CVSS (§16.5): the CNA's newest-version score, else the first ADP container with a score, else
  null ("Not scored"). `source` says which. A missing or unknown severity is computed from the
  score with that CVSS version's bands.
- CWE (§16.8): the CNA's CWE IDs, else the ADP (CISA) CWE IDs; `cweSource` says which.
- Vendors and products: one group per match key, shown by its display name, with a stable
  URL-safe slug (vendors.py).
- Text: every field is untrusted; it goes through clean.strip_html (plain text, no markup).
- References: CNA + ADP; http:// rewritten to https://, then de-duplicated; no exploit tags or
  exploit/PoC hosts (§6, §16.4).
- REJECTED records are kept (the index shows their state) with no scores or KEV/EPSS.
- `engine`, `engineSource` and `featured` stay null / false here; the build sets them
  (pipeline/engines.py, pipeline/featured.txt; T06).
Odd or missing fields never crash the normaliser; only a bad CVE ID or state is an error.
"""

from __future__ import annotations

import math
import re
from datetime import date
from typing import Any

from pipeline.clean import cap, make_title, strip_html
from pipeline.models import SCHEMA_VERSION, Affected, CveRecord, Cvss
from pipeline.references import filter_references
from pipeline.vendors import VendorNames

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_ID_RE = re.compile(r"^CWE-\d+$")
VECTOR_RE = re.compile(r"^[A-Za-z0-9:./()_+-]+$")
CVSS_VERSIONS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")  # newest first
SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
VERSIONS_MAX = 200
OPEN_START = {"", "0", "*", "-", "unspecified", "n/a"}  # "affected from the start"


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _day(value: Any) -> str:
    if isinstance(value, str) and re.match(r"^\d{4}-\d{2}-\d{2}", value):
        try:
            return date.fromisoformat(value[:10]).isoformat()
        except ValueError:
            pass
    return ""


def _english(entries: Any) -> str:
    entries = [e for e in _list(entries) if isinstance(e, dict) and isinstance(e.get("value"), str)]
    for exact in (True, False):
        for e in entries:
            lang = str(e.get("lang") or "").lower()
            if (lang == "en") if exact else lang.startswith("en"):
                return e["value"]
    return entries[0]["value"] if entries else ""


# --- CVSS -------------------------------------------------------------------

def _severity(score: float, key: str, given: Any) -> str:
    if isinstance(given, str) and given.upper() in SEVERITIES:
        return given.upper()
    if key == "cvssV2_0":
        return "LOW" if score < 4.0 else "MEDIUM" if score < 7.0 else "HIGH"
    if score == 0:
        return "NONE"
    return "LOW" if score < 4.0 else "MEDIUM" if score < 7.0 else "HIGH" if score < 9.0 else (
        "CRITICAL"
    )


def _container_cvss(container: dict) -> tuple[str, dict] | None:
    best: tuple[int, str, dict] | None = None
    for m in _list(container.get("metrics")):
        for rank, key in enumerate(CVSS_VERSIONS):
            body = _dict(_dict(m).get(key))
            score = body.get("baseScore")
            if isinstance(score, bool) or not isinstance(score, int | float):
                continue
            if not (math.isfinite(score) and 0 <= score <= 10):
                continue
            if best is None or rank < best[0]:
                best = (rank, key, body)
    return (best[1], best[2]) if best else None


def pick_cvss(cna: dict, adps: list[dict]) -> Cvss | None:
    for source, containers in (("cna", [cna]), ("adp", adps)):
        for container in containers:
            found = _container_cvss(container)
            if found:
                key, body = found
                score = float(body["baseScore"])
                vector = body.get("vectorString")
                vector = vector.strip() if isinstance(vector, str) else ""
                return {
                    "score": score,
                    "severity": _severity(score, key, body.get("baseSeverity")),  # type: ignore[typeddict-item]
                    "vector": vector if VECTOR_RE.match(vector) else None,
                    "source": source,  # type: ignore[typeddict-item]
                }
    return None


# --- CWE --------------------------------------------------------------------

def _container_cwes(container: dict) -> list[str]:
    out: list[str] = []
    for pt in _list(container.get("problemTypes")):
        for d in _list(_dict(pt).get("descriptions")):
            cwe = _dict(d).get("cweId")
            cwe = cwe.strip() if isinstance(cwe, str) else ""
            if CWE_ID_RE.match(cwe) and cwe not in out:
                out.append(cwe)
    return out


def pick_cwe(cna: dict, adps: list[dict]) -> tuple[list[str], str | None]:
    cna_cwes = _container_cwes(cna)
    if cna_cwes:
        return cna_cwes, "cna"
    adp_cwes: list[str] = []
    for adp in adps:
        adp_cwes += [c for c in _container_cwes(adp) if c not in adp_cwes]
    return (adp_cwes, "adp") if adp_cwes else ([], None)


# --- affected ---------------------------------------------------------------

def _version_text(v: dict) -> str:
    start = strip_html(v.get("version")) if isinstance(v.get("version"), str) else ""
    lt = strip_html(v.get("lessThan")) if isinstance(v.get("lessThan"), str) else ""
    lte = strip_html(v.get("lessThanOrEqual")) if isinstance(v.get("lessThanOrEqual"), str) else ""
    open_start = start.lower() in OPEN_START
    if lt:
        return f"before {lt}" if open_start else f"{start} to before {lt}"
    if lte:
        return f"up to {lte}" if open_start else f"{start} to {lte}"
    return start


def versions_text(versions: Any) -> str:
    parts = []
    for v in _list(versions):
        v = _dict(v)
        if v.get("status", "affected") != "affected":
            continue
        text = _version_text(v)
        if text and text not in parts:
            parts.append(text)
    return cap(", ".join(parts), VERSIONS_MAX)


def affected_list(cna: dict, vendors: VendorNames) -> list[Affected]:
    out: list[Affected] = []
    for a in _list(cna.get("affected")):
        if not isinstance(a, dict):
            continue
        out.append({
            "vendor": vendors.display(a.get("vendor")),
            "vendorSlug": vendors.slug(a.get("vendor")),
            "product": vendors.product_display(a.get("vendor"), a.get("product")),
            "productSlug": vendors.product_slug(a.get("product")),
            "versions": versions_text(a.get("versions")),
        })
    return out


# --- record -----------------------------------------------------------------

def normalize(cve: dict, kev: dict, epss: dict, vendors: VendorNames | None = None) -> CveRecord:
    """`vendors` gives vendor display names chosen over the whole data set (the build passes it);
    without it, each vendor keeps this record's own spelling."""
    meta = _dict(_dict(cve).get("cveMetadata"))
    cve_id = meta.get("cveId")
    if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
        raise ValueError(f"bad CVE ID {str(cve_id)[:40]!r}")
    state = meta.get("state")
    if state not in ("PUBLISHED", "REJECTED"):
        raise ValueError(f"{cve_id}: unknown state {str(state)[:20]!r}")

    containers = _dict(cve.get("containers"))
    cna = _dict(containers.get("cna"))
    adps = [a for a in _list(containers.get("adp")) if isinstance(a, dict)]
    rejected = state == "REJECTED"

    description = strip_html(_english(cna.get("rejectedReasons" if rejected else "descriptions")))
    cwe, cwe_source = ([], None) if rejected else pick_cwe(cna, adps)
    references = [] if rejected else filter_references(
        _list(cna.get("references")) + [r for a in adps for r in _list(a.get("references"))]
    )
    return {
        "schemaVersion": SCHEMA_VERSION,
        "id": cve_id,
        "title": make_title(None if rejected else cna.get("title"), description) or cve_id,
        "description": description,
        "published": _day(meta.get("datePublished")),
        "updated": _day(meta.get("dateUpdated")),
        "state": state,
        "cvss": None if rejected else pick_cvss(cna, adps),
        "cwe": cwe,
        "cweSource": cwe_source,  # type: ignore[typeddict-item]
        "affected": [] if rejected else affected_list(
            cna, vendors or VendorNames.from_records([cve]),
        ),
        "kev": None if rejected else kev.get(cve_id),
        "epss": None if rejected else epss.get(cve_id),
        "engine": None,
        "engineSource": None,
        "featured": False,
        "references": references,
    }
