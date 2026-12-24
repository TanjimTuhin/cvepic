"""CVEpiC data pipeline command line.

    python -m pipeline.run [--sample] [--cache-dir DIR] [--out DIR] [--date D]
                           [--deploy-dir DIR] {fetch,build,validate,all}

fetch: brings the CVE List V5 store in DIR/cvelist up to the latest release, downloading only
what is new (T03), then downloads and checks CISA KEV, FIRST EPSS and the MITRE CWE list into
DIR (T04). The first source that fails stops the run with exit code 1.
--sample uses the fixtures in pipeline/tests/fixtures/{cves,feeds} instead of the network.
build: normalises every CVE record with KEV and EPSS (T05), picks its simulation engine from
engines/cwe-map.json, CWE parents or the description (T06), checks it against the record schema,
and writes the static files, gzip-compressed (.json.gz), to --out (default build/data/; T06).
Any record that cannot be normalised or fails the schema, and any file over its size budget,
stops the run with exit code 1.
--date sets the build date written to meta.json (default: today, UTC).
validate: checks the files in --out (pipeline/validate.py; T07): schemas, build date = --date,
record count not more than 0.5% below the last validated run (kept in DIR/last-count.json and
updated only when validation passes), deploy size of --deploy-dir (default --out). Over 800 MB
prints a GitHub Actions warning; over 900 MB, or any other problem, exits with code 1.
all: fetch, build, validate; stops at the first step that fails.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

import jsonschema

from pipeline import validate as validation
from pipeline.engines import map_engine
from pipeline.generate import OutputDirError, write_data
from pipeline.models import SCHEMA_VERSION, CveRecord
from pipeline.normalize import normalize
from pipeline.sources import cwe, epss, kev
from pipeline.sources.cvelist import Client, Store, fetch_cvelist
from pipeline.sources.cwe import fetch_cwe, parse_cwe
from pipeline.sources.epss import fetch_epss, parse_epss
from pipeline.sources.feed import Feed
from pipeline.sources.http import FetchError, HttpClient
from pipeline.sources.kev import fetch_kev, parse_kev
from pipeline.vendors import VendorNames

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "cves"
FEED_FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "feeds"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema" / "cve.schema.json"
DEFAULT_CACHE_DIR = REPO_ROOT / ".cache"
DEFAULT_OUT_DIR = REPO_ROOT / "build" / "data"
FEATURED_PATH = Path(__file__).resolve().parent / "featured.txt"
_FEATURED_LINE_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$")


def load_featured(path: Path = FEATURED_PATH) -> list[str]:
    """The Featured Room CVE IDs, in file order ("#" starts a comment)."""
    ids: list[str] = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        item = line.split("#", 1)[0].strip()
        if not item:
            continue
        if not _FEATURED_LINE_RE.match(item) or item in ids:
            raise ValueError(f"{Path(path).name} line {n}: bad or repeated CVE ID {item!r}")
        ids.append(item)
    return ids


def load_sample_records() -> list[dict]:
    """Read every fixture CVE JSON 5 record, sorted by file name."""
    return [
        json.loads(p.read_text(encoding="utf-8")) for p in sorted(FIXTURE_DIR.glob("CVE-*.json"))
    ]


def load_sample_feeds() -> list[Feed]:
    """Parse the KEV, EPSS and CWE fixtures, exactly as fetched files are parsed."""
    return [
        parse_kev(FEED_FIXTURE_DIR / kev.FILENAME),
        parse_epss(FEED_FIXTURE_DIR / epss.FILENAME),
        parse_cwe(FEED_FIXTURE_DIR / cwe.FILENAME),
    ]


def _report(feed: Feed) -> None:
    print(f"fetch: {feed.name}: {len(feed.records)} records ({feed.version or 'no version'})")


def fetch(sample: bool, cache_dir: Path, client: Client | None = None) -> int:
    try:
        if sample:
            records = load_sample_records()
            print(f"fetch: loaded {len(records)} records from {FIXTURE_DIR.name}/ fixtures")
            for feed in load_sample_feeds():
                _report(feed)
            return 0
        client = client if client is not None else HttpClient()
        result = fetch_cvelist(cache_dir, client)
        if result.up_to_date:
            print(f"fetch: CVE List up to date at {result.release}; nothing downloaded")
        else:
            print(f"fetch: CVE List updated to {result.release}; downloaded "
                  f"{len(result.downloaded)} file(s): {', '.join(result.downloaded)}")
        for fetch_one in (fetch_kev, fetch_epss, fetch_cwe):
            _report(fetch_one(cache_dir, client))
    except FetchError as exc:
        print(f"fetch: error: {exc}", file=sys.stderr)
        return 1
    return 0


class BuildError(Exception):
    pass


@dataclass(frozen=True)
class BuildInputs:
    records: Callable[[], Iterable[dict]]  # the CVE JSON 5 records; the build reads them twice
    kev: dict
    epss: dict
    cwe_parents: dict[str, list[str]]
    sources: dict
    cwe: dict  # the parsed MITRE CWE list, for cwe.json.gz (T19)


def _build_inputs(sample: bool, cache_dir: Path) -> BuildInputs:
    """CVE records, KEV, EPSS and CWE: fixtures, or the fetch cache."""
    if sample:
        root, records, release = FEED_FIXTURE_DIR, load_sample_records, None
    else:
        store = Store(Path(cache_dir) / "cvelist")
        root = Path(cache_dir)
        needed = [store.baseline_path, root / kev.FILENAME, root / epss.FILENAME,
                  root / cwe.FILENAME]
        missing = [p.name for p in needed if not p.is_file()]
        if missing:
            raise BuildError(f"no fetch cache in {cache_dir} (missing {', '.join(missing)}); "
                             "run fetch first")
        state = store.load_state()
        records, release = store.iter_records, state.release if state else None
    kev_feed = parse_kev(root / kev.FILENAME)
    epss_feed = parse_epss(root / epss.FILENAME)
    cwe_feed = parse_cwe(root / cwe.FILENAME)
    return BuildInputs(
        records=records,
        kev=kev_feed.records,
        epss=epss_feed.records,
        cwe_parents={k: list(v["parents"]) for k, v in cwe_feed.records.items()},
        sources={"cveList": release, "kev": kev_feed.version, "epss": epss_feed.version,
                 "cwe": cwe_feed.version},
        cwe=cwe_feed.records,
    )


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def build(sample: bool, cache_dir: Path = DEFAULT_CACHE_DIR, out_dir: Path = DEFAULT_OUT_DIR,
          build_date: str | None = None) -> int:
    """Normalise every record, choose its engine, check it against the schema, write the files."""
    try:
        inputs = _build_inputs(sample, cache_dir)
        featured = load_featured()
        featured_set = set(featured)
        # Pass 1: vendor and product display names are chosen over the whole data set.
        try:
            vendors = VendorNames.from_records(inputs.records())
        except ValueError as exc:
            raise BuildError(f"vendor names: {exc}") from exc
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        counts = {"PUBLISHED": 0, "REJECTED": 0}
        sources = {"cwe": 0, "cwe-parent": 0, "inferred": 0}

        def records() -> Iterator[CveRecord]:
            for n, raw in enumerate(inputs.records(), start=1):
                try:
                    record = normalize(raw, inputs.kev, inputs.epss, vendors)
                except ValueError as exc:
                    raise BuildError(f"record {n}: {exc}") from exc
                engine, source = map_engine(record, parents=inputs.cwe_parents)
                record["engine"], record["engineSource"] = engine, source  # type: ignore[typeddict-item]
                record["featured"] = record["id"] in featured_set and record["state"] == "PUBLISHED"
                error = next(iter(validator.iter_errors(record)), None)
                if error is not None:
                    raise BuildError(f"{record['id']}: record fails the schema: {error.message}")
                counts[record["state"]] += 1
                if source:
                    sources[source] += 1
                yield record

        summary = write_data(records(), Path(out_dir), build_date=build_date or _today(),
                             sources=inputs.sources, featured=featured, cwe=inputs.cwe)
    except (BuildError, FetchError, OutputDirError, ValueError) as exc:
        print(f"build: error: {exc}", file=sys.stderr)
        return 1
    total = sum(counts.values())
    with_engine = sum(sources.values())
    print(f"build: normalised {total} records ({counts['PUBLISHED']} published, "
          f"{counts['REJECTED']} rejected), all valid against schema v{SCHEMA_VERSION}")
    print(f"build: engine for {with_engine} published records (cwe {sources['cwe']}, "
          f"cwe-parent {sources['cwe-parent']}, inferred {sources['inferred']})")
    print(f"build: wrote {summary.files} files to {out_dir}: {summary.bytes:,} bytes deployed "
          f"(gzip), {summary.raw_bytes:,} bytes raw; largest shard {summary.largest_shard_raw:,} "
          f"raw / {summary.largest_shard_gzip:,} gzip, largest index file "
          f"{summary.largest_index_raw:,} raw / {summary.largest_index_gzip:,} gzip, "
          f"largest vendor file "
          f"{summary.largest_vendor_raw:,} raw, {summary.split_vendors} vendor(s) split by year")
    return 0


LAST_COUNT_FILE = "last-count.json"


def _previous_count(cache_dir: Path) -> tuple[int | None, str | None]:
    """The record count of the last validated run, and a notice when it cannot be used."""
    path = Path(cache_dir) / LAST_COUNT_FILE
    if not path.is_file():
        return None, None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        records = value["records"]
        if isinstance(records, bool) or not isinstance(records, int) or records < 0:
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None, f"{path.name} is unreadable; the count check is skipped this run"
    return records, None


def validate(sample: bool, out_dir: Path = DEFAULT_OUT_DIR, cache_dir: Path = DEFAULT_CACHE_DIR,
             today: str | None = None, deploy_dir: Path | None = None) -> int:
    """Check the built files; on success remember the record count for the next run."""
    today = today or _today()
    previous, notice = (None, "sample data: the count check is skipped") if sample else \
        _previous_count(cache_dir)
    report = validation.validate_data(out_dir, today=today, previous_count=previous,
                                      deploy_dir=deploy_dir)
    for line in ([notice] if notice else []) + report.notices:
        print(f"validate: {line}")
    if report.size_level == "warn":
        print(f"::warning title=Deploy size::{report.size_message}")
    elif report.size_level == "fail":
        print(f"::error title=Deploy size::{report.size_message}")
    if report.errors:
        for error in report.errors:
            print(f"validate: error: {error}", file=sys.stderr)
        print(f"validate: {len(report.errors)} problem(s) found", file=sys.stderr)
        return 1
    if not sample:
        path = Path(cache_dir) / LAST_COUNT_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"records": report.records, "updated": today}) + "\n",
                        encoding="utf-8")
    print(f"validate: ok: {report.files} files, {report.records} records, "
          f"{report.deployed_bytes:,} bytes deployed")
    return 0


def _iso_date(value: str) -> str:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(f"not a YYYY-MM-DD date: {value!r}")


def main(argv: list[str] | None = None, *, client: Client | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pipeline.run", description="CVEpiC data pipeline"
    )
    parser.add_argument("--sample", action="store_true",
                        help="use the test fixtures instead of the network")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR,
                        help="where downloads and fetch state are kept (default: .cache/)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR,
                        help="where build writes the static files (default: build/data/)")
    parser.add_argument("--date", type=_iso_date, default=None,
                        help="build date for meta.json, YYYY-MM-DD (default: today, UTC)")
    parser.add_argument("--deploy-dir", type=Path, default=None,
                        help="folder whose stored size validate checks (default: --out)")
    parser.add_argument("command", choices=["fetch", "build", "validate", "all"])
    args = parser.parse_args(argv)
    if args.command == "all" and args.date is None:
        args.date = _today()  # build and validate agree even if the run crosses midnight UTC

    if args.command in ("fetch", "all"):
        code = fetch(args.sample, args.cache_dir, client)
        if code:
            return code
    if args.command in ("build", "all"):
        code = build(args.sample, args.cache_dir, args.out, args.date)
        if code:
            return code
    if args.command in ("validate", "all"):
        return validate(args.sample, args.out, args.cache_dir, args.date, args.deploy_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
