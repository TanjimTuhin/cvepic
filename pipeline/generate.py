"""Static data files for the site (DESIGN 6 "file layout"; T06).

    cve/{year}/{number // 500}.json.gz   full records keyed by CVE ID (rejected ones too)
    index/{year}.json.gz                 search rows; index/{year}-{n}.json.gz when over budget
    vendor/{vendorSlug}.json.gz          a vendor's published CVE IDs; a vendor over budget
                                         gets vendor/{vendorSlug}/{year}.json.gz files and a
                                         small index in vendor/{vendorSlug}.json.gz
    lists/kev.json.gz, recent.json.gz, featured.json.gz
    stats/trends.json.gz
    cwe.json.gz                          MITRE CWE names, kinds, status and view-1000 parents
                                         (weaknesses and groupings; views left out) for the
                                         Analyst Lab's weakness-type task (T19)
    meta.json.gz                         build date, totals, schema version, sources, index files

Every file is compact UTF-8 JSON, stored gzip-compressed (owner decision at T06): the site
fetches it and decompresses it with DecompressionStream, or parses it as plain JSON if a server
already decompressed it (T09). Size budgets (DESIGN 16.2) are checked on every file: raw = the
JSON before compression (phone memory), gzip = the bytes stored and deployed. A file over budget
stops the build, and an earlier build in the output directory is left untouched.
Only published records go into the index, vendor files, lists and trends (owner decision C).
"""

from __future__ import annotations

import gzip
import json
import math
import re
import shutil
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from pipeline.clean import cap, strip_html
from pipeline.models import SCHEMA_VERSION, CveRecord

SHARD_MAX_RAW = 2_500_000
SHARD_MAX_GZIP = 800_000
INDEX_MAX_GZIP = 1_000_000
INDEX_MAX_RAW = SHARD_MAX_RAW  # owner decision after T06: index files also protect phone memory
VENDOR_MAX_RAW = SHARD_MAX_RAW  # owner decision 4 at T06: vendor files have the shard budget
VENDOR_MAX_GZIP = SHARD_MAX_GZIP
SHARD_SIZE = 500  # CVE numbers per shard (owner decision 1 at T06)
GZIP_LEVEL = 9
EXT = ".json.gz"
INDEX_TITLE_MAX = 100
RECENT_COUNT = 100
TOP_CWES = 10
SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
INDEX_FIELDS = ["id", "title", "vendor", "severity", "kev", "engine"]  # engine: T12 Explore filters

# Owner decision H (T06): uppercase, year >= 1999, number of 4+ digits, no leading 0 past 4.
_ID_RE = re.compile(r"^CVE-(\d{4})-(\d{4}|[1-9]\d{4,18})\Z")
_SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\Z")
_CWE_ID_RE = re.compile(r"^CWE-[1-9][0-9]{0,5}\Z")
CWE_KINDS = ("weakness", "grouping")  # views are not weakness types


class BudgetError(ValueError):
    pass


class OutputDirError(ValueError):
    pass


def _parse_id(cve_id: object) -> tuple[int, int]:
    m = _ID_RE.match(cve_id) if isinstance(cve_id, str) else None
    if not m or int(m.group(1)) < 1999 or int(m.group(2)) == 0:
        raise ValueError(f"not a valid CVE ID: {str(cve_id)[:40]!r}")
    return int(m.group(1)), int(m.group(2))


def shard_path(cve_id: str) -> str:
    """The shard file of a CVE, relative to the data root: cve/{year}/{number // 500}.json.gz."""
    year, number = _parse_id(cve_id)
    return f"cve/{year}/{number // SHARD_SIZE}{EXT}"


def _dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data, GZIP_LEVEL, mtime=0)


@dataclass
class Summary:
    files: int
    bytes: int  # stored (deployed) bytes, gzip
    raw_bytes: int  # the same files' JSON before compression
    largest_shard_raw: int
    largest_shard_gzip: int
    largest_index_gzip: int
    largest_index_raw: int
    largest_vendor_raw: int
    split_vendors: int


class _Writer:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.files = 0
        self.bytes = 0
        self.raw_bytes = 0

    def write(self, rel: str, text: str) -> tuple[int, int]:
        """Write gzip-compressed JSON; return (raw size, stored size)."""
        raw = (text + "\n").encode("utf-8")
        data = _gzip(raw)
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.files += 1
        self.bytes += len(data)
        self.raw_bytes += len(raw)
        return len(raw), len(data)


def _check_budget(rel: str, sizes: tuple[int, int], max_raw: int, max_gzip: int) -> None:
    raw, gz = sizes
    if raw > max_raw:
        raise BudgetError(f"{rel}: {raw:,} bytes raw is over {max_raw:,}")
    if gz > max_gzip:
        raise BudgetError(f"{rel}: {gz:,} bytes gzip is over {max_gzip:,}")


def _check_out_dir(out_dir: Path) -> None:
    """The output directory may be replaced only if it is missing, empty or an earlier build."""
    if out_dir.exists():
        if not out_dir.is_dir():
            raise OutputDirError(f"{out_dir} is not a directory")
        if any(out_dir.iterdir()) and not (out_dir / f"meta{EXT}").is_file():
            raise OutputDirError(f"{out_dir} is not empty and holds no earlier build "
                                 f"(no meta{EXT}); refusing to replace it")


def _partial_dir(out_dir: Path) -> Path:
    """Files are written here first; the earlier build is replaced only when all is written."""
    return out_dir.parent / f".{out_dir.name}.partial"


def _replace(partial: Path, out_dir: Path) -> None:
    _check_out_dir(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    partial.rename(out_dir)


def _vendor(record: CveRecord) -> str | None:
    """The first vendor the record names, or None ("Vendor not specified")."""
    return next((a["vendor"] for a in record["affected"] if a["vendor"] is not None), None)


def _severity(record: CveRecord) -> str | None:
    return record["cvss"]["severity"] if record["cvss"] else None


def _split_index(year: int, rows: list[list]) -> list[str]:
    """One file's JSON for the year if it fits both budgets (raw and gzip), else equal parts
    that each fit."""
    def doc(part_rows: list[list]) -> str:
        return _dumps({"year": year, "fields": INDEX_FIELDS, "rows": part_rows})

    def sizes(text: str) -> tuple[int, int]:
        raw = (text + "\n").encode("utf-8")
        return len(raw), len(_gzip(raw))

    def fits(text: str) -> bool:
        raw, gz = sizes(text)
        return raw <= INDEX_MAX_RAW and gz <= INDEX_MAX_GZIP

    whole = doc(rows)
    if fits(whole):
        return [whole]
    raw, gz = sizes(whole)
    parts = max(math.ceil(raw / (INDEX_MAX_RAW * 0.9)), math.ceil(gz / (INDEX_MAX_GZIP * 0.9)))
    while True:
        per = math.ceil(len(rows) / parts)
        docs = [doc(rows[i:i + per]) for i in range(0, len(rows), per)]
        if all(fits(d) for d in docs):
            return docs
        if per == 1:
            raise BudgetError(f"index {year}: one row is over the index budget")
        parts += 1


def _write_vendor(w: _Writer, slug: str, name: str, cves: list[str]) -> tuple[int, bool]:
    """One file, or, if that is over budget, one file per CVE year plus a small index file.
    Returns (largest raw size written, whether it was split)."""
    rel = f"vendor/{slug}{EXT}"
    text = _dumps({"slug": slug, "name": name, "cves": cves})
    raw = len((text + "\n").encode("utf-8"))
    if raw <= VENDOR_MAX_RAW and len(_gzip((text + "\n").encode("utf-8"))) <= VENDOR_MAX_GZIP:
        w.write(rel, text)
        return raw, False
    by_year: dict[int, list[str]] = defaultdict(list)
    for cid in cves:
        by_year[_parse_id(cid)[0]].append(cid)
    largest = 0
    years = {}
    for year in sorted(by_year):
        year_rel = f"vendor/{slug}/{year}{EXT}"
        sizes = w.write(year_rel, _dumps(
            {"slug": slug, "name": name, "year": year, "cves": by_year[year]}))
        _check_budget(year_rel, sizes, VENDOR_MAX_RAW, VENDOR_MAX_GZIP)
        largest = max(largest, sizes[0])
        years[str(year)] = {"count": len(by_year[year]), "file": year_rel}
    sizes = w.write(rel, _dumps({"slug": slug, "name": name, "years": years}))
    _check_budget(rel, sizes, VENDOR_MAX_RAW, VENDOR_MAX_GZIP)
    return max(largest, sizes[0]), True


def cwe_catalog(cwe: Mapping[str, Mapping], version: str | None) -> dict:
    """The CWE names the site shows (T19): plain-text names, kind, status and parents, in
    number order. Names are untrusted text: HTML is stripped like every other source field."""
    entries = {}
    for cwe_id, entry in cwe.items():
        if not isinstance(cwe_id, str) or not _CWE_ID_RE.match(cwe_id):
            raise ValueError(f"CWE catalog: bad CWE ID {str(cwe_id)[:40]!r}")
        if entry["kind"] not in CWE_KINDS:
            continue
        parents = [p for p in entry["parents"] if isinstance(p, str) and _CWE_ID_RE.match(p)]
        entries[cwe_id] = {"name": strip_html(entry["name"]), "kind": entry["kind"],
                           "status": entry["status"], "parents": parents}
    return {"version": version,
            "cwes": dict(sorted(entries.items(), key=lambda kv: int(kv[0][4:])))}


def write_data(
    records: Iterable[CveRecord], out_dir: Path, *, build_date: str, sources: dict,
    featured: Sequence[str], cwe: Mapping[str, Mapping] | None = None,
) -> Summary:
    """Write every file under out_dir and check budgets. An earlier build there is replaced only
    when everything was written; a failed build leaves it untouched."""
    out_dir = Path(out_dir)
    _check_out_dir(out_dir)
    shards: dict[tuple[int, int], list[tuple[tuple[int, int], str, str]]] = defaultdict(list)
    index_rows: dict[int, list[tuple[tuple[int, int], list]]] = defaultdict(list)
    vendors: dict[str, dict] = {}
    kev_list: list[dict] = []
    recent: list[tuple[str, tuple[int, int], dict]] = []
    by_id: dict[str, CveRecord] = {}
    featured_set = set(featured)
    years: dict[str, dict] = {}
    kev_years: Counter[str] = Counter()
    engines: Counter[str] = Counter()
    totals: Counter[str] = Counter()

    for record in records:
        cid = record["id"]
        key = _parse_id(cid)
        shards[(key[0], key[1] // SHARD_SIZE)].append((key, cid, _dumps(record)))
        totals["records"] += 1
        if cid in featured_set:
            by_id[cid] = record
        if record["state"] != "PUBLISHED":
            totals["rejected"] += 1
            continue
        totals["published"] += 1
        title, vendor, severity = record["title"], _vendor(record), _severity(record)
        index_rows[key[0]].append(
            (key, [cid, cap(title, INDEX_TITLE_MAX), vendor, severity, 1 if record["kev"] else 0,
                   record["engine"]])
        )
        for a in record["affected"]:
            slug = a["vendorSlug"]
            if slug is None:
                continue  # no vendor named: no vendor file
            if not isinstance(slug, str) or not _SLUG_RE.match(slug):
                raise ValueError(f"{cid}: bad vendor slug {str(slug)[:40]!r}")
            v = vendors.setdefault(slug, {"name": a["vendor"], "cves": set()})
            v["cves"].add(cid)
        if record["kev"]:
            totals["kev"] += 1
            kev_years[record["kev"]["added"][:4]] += 1
            kev_list.append({"id": cid, "title": title, "vendor": vendor, "severity": severity,
                             "added": record["kev"]["added"], "due": record["kev"]["due"]})
        recent.append((record["published"], key, {"id": cid, "title": title, "vendor": vendor,
                                                  "severity": severity,
                                                  "published": record["published"]}))
        if len(recent) > 4 * RECENT_COUNT:
            recent.sort(key=lambda r: (r[0], r[1]), reverse=True)
            del recent[RECENT_COUNT:]
        if record["engine"]:
            totals["withEngine"] += 1
            engines[record["engine"]] += 1
        y = years.setdefault(record["published"][:4] or "unknown", {
            "total": 0, "severity": dict.fromkeys((*SEVERITIES, "unscored"), 0), "kev": 0,
            "cwes": Counter(), "engines": Counter(),
        })
        y["total"] += 1
        y["severity"][severity or "unscored"] += 1
        y["kev"] += 1 if record["kev"] else 0
        y["cwes"].update(record["cwe"])
        if record["engine"]:
            y["engines"][record["engine"]] += 1

    for cid in featured:
        rec = by_id.get(cid)
        if rec is None or rec["state"] != "PUBLISHED":
            raise ValueError(f"featured CVE {cid} is not a published record in the data")

    partial = _partial_dir(out_dir)
    if partial.exists():
        shutil.rmtree(partial)
    partial.mkdir(parents=True)
    w = _Writer(partial)
    largest_raw = largest_gz = largest_index = largest_index_raw = 0
    largest_vendor = split_vendors = 0
    for year, bucket in sorted(shards):
        rel = f"cve/{year}/{bucket}{EXT}"
        items = sorted(shards[(year, bucket)])
        sizes = w.write(rel, "{" + ",".join(f"{_dumps(c)}:{s}" for _, c, s in items) + "}")
        _check_budget(rel, sizes, SHARD_MAX_RAW, SHARD_MAX_GZIP)
        largest_raw, largest_gz = max(largest_raw, sizes[0]), max(largest_gz, sizes[1])

    index_files: dict[str, list[str]] = {}
    for year in sorted(index_rows):
        rows = [row for _, row in sorted(index_rows[year], key=lambda r: r[0])]
        docs = _split_index(year, rows)
        names = ([f"index/{year}{EXT}"] if len(docs) == 1
                 else [f"index/{year}-{n}{EXT}" for n in range(1, len(docs) + 1)])
        for rel, text in zip(names, docs, strict=True):
            sizes = w.write(rel, text)
            _check_budget(rel, sizes, INDEX_MAX_RAW, INDEX_MAX_GZIP)
            largest_index = max(largest_index, sizes[1])
            largest_index_raw = max(largest_index_raw, sizes[0])
        index_files[str(year)] = names

    for slug in sorted(vendors):
        v = vendors[slug]
        size, split = _write_vendor(w, slug, v["name"], sorted(v["cves"], key=_parse_id))
        largest_vendor = max(largest_vendor, size)
        split_vendors += split

    kev_list.sort(key=lambda k: (k["added"], _parse_id(k["id"])), reverse=True)
    w.write(f"lists/kev{EXT}", _dumps({"cves": kev_list}))
    recent.sort(key=lambda r: (r[0], r[1]), reverse=True)
    w.write(f"lists/recent{EXT}", _dumps({"cves": [r[2] for r in recent[:RECENT_COUNT]]}))
    w.write(f"lists/featured{EXT}", _dumps({"cves": [
        {"id": cid, "title": by_id[cid]["title"], "engine": by_id[cid]["engine"]}
        for cid in featured
    ]}))

    w.write(f"stats/trends{EXT}", _dumps({
        "years": {
            year: {
                "total": y["total"], "severity": y["severity"], "kev": y["kev"],
                "topCwes": [[c, n] for c, n in sorted(y["cwes"].items(),
                                                       key=lambda cn: (-cn[1], cn[0]))[:TOP_CWES]],
                "engines": dict(sorted(y["engines"].items())),
            }
            for year, y in sorted(years.items())
        },
        "kevAddedPerYear": dict(sorted(kev_years.items())),
    }))

    w.write(f"cwe{EXT}", _dumps(cwe_catalog(cwe or {}, sources.get("cwe"))))

    meta = {
        "schemaVersion": SCHEMA_VERSION,
        "updated": build_date,
        "totals": {k: totals[k] for k in ("records", "published", "rejected", "kev",
                                          "withEngine")},
        "engines": dict(sorted(engines.items())),
        "sources": sources,
        "index": index_files,
    }
    w.write(f"meta{EXT}", _dumps(meta))
    _replace(partial, out_dir)
    return Summary(files=w.files, bytes=w.bytes, raw_bytes=w.raw_bytes,
                   largest_shard_raw=largest_raw, largest_shard_gzip=largest_gz,
                   largest_index_gzip=largest_index, largest_index_raw=largest_index_raw,
                   largest_vendor_raw=largest_vendor,
                   split_vendors=split_vendors)
