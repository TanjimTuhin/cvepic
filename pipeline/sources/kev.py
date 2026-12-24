"""CISA Known Exploited Vulnerabilities catalog (JSON) -> {CVE ID: {"added", "due"}}.

The record shape matches `kev` in pipeline/schema/cve.schema.json (models.Kev).
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from pipeline.models import Kev
from pipeline.sources.feed import Downloader, Feed, fail, fetch_feed

NAME = "KEV"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FILENAME = "kev.json"
MAX_BYTES = 50_000_000  # the real file is about 2 MB
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _date(value: object, field: str, where: str) -> str:
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            date.fromisoformat(value)
            return value
        except ValueError:
            pass
    raise fail(NAME, f"{where}: bad {field} {value!r}")


def _catalog_version(value: object) -> str:
    """`2026.12.23`; anything else is an error, because the version reaches meta.json."""
    if isinstance(value, str) and re.fullmatch(r"\d{4}\.\d{2}\.\d{2}", value):
        try:
            date.fromisoformat(value.replace(".", "-"))
            return value
        except ValueError:
            pass
    raise fail(NAME, f"bad catalogVersion {str(value)[:40]!r}")


def parse_kev(path: Path) -> Feed:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise fail(NAME, f"cannot read {Path(path).name}: {exc}") from exc
    except (ValueError, UnicodeDecodeError) as exc:
        raise fail(NAME, f"file is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise fail(NAME, "file is not a JSON object")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise fail(NAME, "no vulnerabilities list")
    if not vulns:
        raise fail(NAME, "catalog has no entries")
    if data.get("count") != len(vulns):
        raise fail(NAME, f"catalog says count {data.get('count')!r} but {len(vulns)} entries")

    records: dict[str, Kev] = {}
    for i, v in enumerate(vulns, start=1):
        where = f"entry {i}"
        if not isinstance(v, dict):
            raise fail(NAME, f"{where} is not an object")
        cve_id = v.get("cveID")
        if not isinstance(cve_id, str) or not CVE_ID_RE.match(cve_id):
            raise fail(NAME, f"{where}: bad CVE ID {cve_id!r}")
        where = f"entry {i} ({cve_id})"
        if cve_id in records:
            raise fail(NAME, f"{where}: duplicate {cve_id}")
        records[cve_id] = {
            "added": _date(v.get("dateAdded"), "dateAdded", where),
            "due": _date(v.get("dueDate"), "dueDate", where),
        }
    return Feed(name=NAME, version=_catalog_version(data.get("catalogVersion")), records=records)


def fetch_kev(cache_dir: Path, client: Downloader) -> Feed:
    return fetch_feed(
        client, name=NAME, url=KEV_URL, dest=Path(cache_dir) / FILENAME,
        max_bytes=MAX_BYTES, parse=parse_kev,
    )
