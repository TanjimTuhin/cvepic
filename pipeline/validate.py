"""Check a built data folder before it is deployed (T07, DESIGN §16.2).

    validate_data(out_dir, today=..., previous_count=..., deploy_dir=...) -> Report

- Every file must be a gzip stream of JSON that passes its schema (pipeline/schema/). Shards are
  checked record by record against the record schema, and each record must sit under its own
  ID in the shard `shard_path` names. Any file the build does not write is an error.
- A vendor split by year must list exactly its year files, with the right counts.
- meta.json.gz must exist, carry today's build date, list exactly the index files present, and
  its record total must match the records in the shards.
- The record count may not fall more than 0.5% below the previous run's count.
- Deploy size counts the bytes actually stored (the .json.gz files, plus anything else in the
  deploy folder): over 800 MB is a warning, over 900 MB is an error.

Read-only: nothing in the folder is changed.
"""

from __future__ import annotations

import gzip
import json
import re
import zlib
from dataclasses import dataclass, field
from pathlib import Path

import jsonschema

from pipeline.generate import shard_path

SCHEMA_DIR = Path(__file__).resolve().parent / "schema"
MB = 1_000_000  # decimal, like the file budgets
WARN_BYTES = 800 * MB
FAIL_BYTES = 900 * MB
COUNT_DROP_MAX = 0.005

_SHARD_RE = re.compile(r"^cve/\d{4}/\d+\.json\.gz$")
_INDEX_RE = re.compile(r"^index/\d{4}(-\d+)?\.json\.gz$")
_VENDOR_RE = re.compile(r"^vendor/[a-z0-9]+(-[a-z0-9]+)*(/\d{4})?\.json\.gz$")
_FIXED = {
    "meta.json.gz": ("meta.schema.json", None),
    "lists/kev.json.gz": ("lists.schema.json", "kev"),
    "lists/recent.json.gz": ("lists.schema.json", "recent"),
    "lists/featured.json.gz": ("lists.schema.json", "featured"),
    "stats/trends.json.gz": ("trends.schema.json", None),
    "cwe.json.gz": ("cwe.schema.json", None),
}


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)
    files: int = 0
    records: int = 0
    deployed_bytes: int = 0
    size_level: str = "ok"
    size_message: str | None = None


def _validator(name: str, part: str | None = None) -> jsonschema.Draft202012Validator:
    schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    if part is not None:
        schema = {**schema, "$ref": f"#/$defs/{part}"}
    return jsonschema.Draft202012Validator(schema)


def deploy_bytes(folder: Path) -> int:
    """Bytes actually stored: the sum of every file's size on disk, as GitHub Pages counts it."""
    return sum(p.stat().st_size for p in Path(folder).rglob("*") if p.is_file())


def size_verdict(total: int) -> tuple[str, str | None]:
    """("ok", None), ("warn", message) over 800 MB, ("fail", message) over 900 MB."""
    size = f"{total / MB:,.1f} MB"
    if total > FAIL_BYTES:
        return "fail", f"deploy size {size} is over the {FAIL_BYTES // MB} MB limit"
    if total > WARN_BYTES:
        return "warn", (f"deploy size {size} is over {WARN_BYTES // MB} MB "
                        f"(the build fails over {FAIL_BYTES // MB} MB)")
    return "ok", None


def check_count(current: int, previous: int) -> str | None:
    """An error message when `current` is more than 0.5% below `previous`, else None."""
    if current < previous * (1 - COUNT_DROP_MAX):
        return (f"record count {current:,} is more than {COUNT_DROP_MAX:.1%} lower than the "
                f"previous run's {previous:,}")
    return None


def _load(path: Path) -> object:
    data = path.read_bytes()
    if data[:2] != b"\x1f\x8b":
        raise ValueError("not a gzip file")
    try:
        text = gzip.decompress(data)
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"corrupt gzip: {exc}") from exc
    try:
        return json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"not JSON: {exc}") from exc


def _first_error(validator: jsonschema.Draft202012Validator, value: object) -> str | None:
    error = next(iter(validator.iter_errors(value)), None)
    if error is None:
        return None
    where = "/".join(str(p) for p in error.absolute_path)
    return f"{where}: {error.message}" if where else error.message


def validate_data(out_dir: Path, *, today: str, previous_count: int | None = None,
                  deploy_dir: Path | None = None) -> Report:
    out = Path(out_dir)
    report = Report()
    if not out.is_dir():
        report.errors.append(f"{out}: no data folder")
        return report

    record_v = _validator("cve.schema.json")
    index_v, vendor_v = _validator("index.schema.json"), _validator("vendor.schema.json")
    fixed_v = {rel: _validator(*spec) for rel, spec in _FIXED.items()}
    index_files: set[str] = set()
    vendor_indexes: dict[str, dict] = {}  # vendor/{slug}.json.gz of a split vendor -> years
    vendor_years: dict[str, dict] = {}  # vendor/{slug}/{year}.json.gz -> its content
    meta = None

    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        rel = path.relative_to(out).as_posix()
        report.files += 1
        if rel in fixed_v:
            validator = fixed_v[rel]
        elif _SHARD_RE.match(rel):
            validator = None
        elif _INDEX_RE.match(rel):
            validator = index_v
            index_files.add(rel)
        elif _VENDOR_RE.match(rel):
            validator = vendor_v
        else:
            report.errors.append(f"{rel}: not a file the build writes")
            continue
        try:
            value = _load(path)
        except ValueError as exc:
            report.errors.append(f"{rel}: {exc}")
            continue

        if validator is None:  # a shard: {id: record}
            if not isinstance(value, dict):
                report.errors.append(f"{rel}: a shard must be an object of records")
                continue
            for key, record in value.items():
                report.records += 1
                problem = _first_error(record_v, record)
                if problem:
                    report.errors.append(f"{rel}: {key}: {problem}")
                elif record["id"] != key:
                    report.errors.append(f"{rel}: key {key} holds record {record['id']}")
                elif shard_path(key) != rel:
                    report.errors.append(f"{rel}: {key} belongs in {shard_path(key)}")
            continue
        problem = _first_error(validator, value)
        if problem:
            report.errors.append(f"{rel}: {problem}")
        elif rel == "meta.json.gz":
            meta = value
        elif validator is vendor_v and "years" in value:
            vendor_indexes[rel] = value["years"]
        elif validator is vendor_v and rel.count("/") == 2:
            vendor_years[rel] = value
            slug, year = rel.removesuffix(".json.gz").split("/")[1:]
            if (value["slug"], str(value.get("year"))) != (slug, year):
                report.errors.append(f"{rel}: holds slug {value['slug']} year "
                                     f"{value.get('year')}")

    listed_years: set[str] = set()
    for rel, years in sorted(vendor_indexes.items()):
        for entry in years.values():
            listed_years.add(entry["file"])
            year_file = vendor_years.get(entry["file"])
            if year_file is None:
                report.errors.append(f"{entry['file']}: listed in {rel} but missing")
            elif len(year_file["cves"]) != entry["count"]:
                report.errors.append(f"{entry['file']}: holds {len(year_file['cves'])} CVEs, "
                                     f"{rel} says {entry['count']}")
    for rel in sorted(set(vendor_years) - listed_years):
        index = rel.rsplit("/", 1)[0] + ".json.gz"
        report.errors.append(f"{rel}: not listed in {index}")

    if not (out / "meta.json.gz").is_file():
        report.errors.append("meta.json.gz: missing")
    elif meta is not None:
        if meta["updated"] != today:
            report.errors.append(f"meta.json.gz: build date {meta['updated']} is not today "
                                 f"({today})")
        listed = {f for files in meta["index"].values() for f in files}
        for rel in sorted(listed - index_files):
            report.errors.append(f"{rel}: listed in meta.json.gz but missing")
        for rel in sorted(index_files - listed):
            report.errors.append(f"{rel}: not listed in meta.json.gz")
        if meta["totals"]["records"] != report.records:
            report.errors.append(f"meta.json.gz: totals say {meta['totals']['records']:,} "
                                 f"records, the shards hold {report.records:,}")

    if previous_count is None:
        report.notices.append("no previous record count; the count check is skipped")
    else:
        problem = check_count(report.records, previous_count)
        if problem:
            report.errors.append(problem)

    report.deployed_bytes = deploy_bytes(deploy_dir if deploy_dir is not None else out)
    report.size_level, report.size_message = size_verdict(report.deployed_bytes)
    if report.size_level == "fail":
        report.errors.append(report.size_message)
    return report
