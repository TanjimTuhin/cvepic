"""FIRST EPSS daily scores (gzip CSV) -> {CVE ID: {"score", "percentile"}}.

File layout: an optional `#model_version:...,score_date:...` line, the header
`cve,epss,percentile`, then one row per CVE. The record shape matches `epss` in
pipeline/schema/cve.schema.json (models.Epss).
"""

from __future__ import annotations

import gzip
import math
import zlib
from pathlib import Path

from pipeline.models import Epss
from pipeline.sources.feed import Downloader, Feed, fail, fetch_feed
from pipeline.sources.kev import CVE_ID_RE

NAME = "EPSS"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
FILENAME = "epss.csv.gz"
MAX_BYTES = 100_000_000  # the real file is about 3 MB
HEADER = ["cve", "epss", "percentile"]


def _metadata(line: str) -> dict[str, str]:
    out = {}
    for part in line.lstrip("#").split(","):
        key, sep, value = part.partition(":")
        if sep:
            out[key.strip()] = value.strip()
    return out


def _unit(value: str, where: str) -> float:
    try:
        x = float(value)
    except ValueError as exc:
        raise fail(NAME, f"{where}: bad number {value!r}") from exc
    if not (math.isfinite(x) and 0.0 <= x <= 1.0):
        raise fail(NAME, f"{where}: {value!r} is outside 0..1")
    return x


def parse_epss(path: Path) -> Feed:
    try:
        with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
            text = f.read()
    except FileNotFoundError as exc:
        raise fail(NAME, f"cannot read {Path(path).name}: {exc}") from exc
    except (OSError, EOFError, zlib.error, UnicodeDecodeError) as exc:
        raise fail(NAME, f"file is not a valid gzip CSV ({exc})") from exc

    lines = text.splitlines()
    meta: dict[str, str] = {}
    start = 0
    if lines and lines[0].startswith("#"):
        meta = _metadata(lines[0])
        start = 1
    if len(lines) <= start:
        raise fail(NAME, "file has no header")
    header = [h.strip() for h in lines[start].split(",")]
    if header != HEADER:
        raise fail(NAME, f"line {start + 1}: unexpected header {lines[start]!r}")

    records: dict[str, Epss] = {}
    for n, line in enumerate(lines[start + 1 :], start=start + 2):
        if not line.strip():
            continue
        where = f"line {n}"
        fields = line.split(",")
        if len(fields) != 3:
            raise fail(NAME, f"{where}: expected 3 fields, found {len(fields)}")
        cve_id = fields[0].strip()
        if not CVE_ID_RE.match(cve_id):
            raise fail(NAME, f"{where}: bad CVE ID {cve_id!r}")
        if cve_id in records:
            raise fail(NAME, f"{where}: duplicate {cve_id}")
        records[cve_id] = {"score": _unit(fields[1], where), "percentile": _unit(fields[2], where)}
    if not records:
        raise fail(NAME, "file has no rows")

    score_date = meta.get("score_date", "")[:10] or None
    return Feed(name=NAME, version=score_date, records=records)


def fetch_epss(cache_dir: Path, client: Downloader) -> Feed:
    return fetch_feed(
        client, name=NAME, url=EPSS_URL, dest=Path(cache_dir) / FILENAME,
        max_bytes=MAX_BYTES, parse=parse_epss,
    )
