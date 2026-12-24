"""CVEpiC data pipeline command line.

    python -m pipeline.run [--sample] [--cache-dir DIR] {fetch,build,all}

fetch: brings the CVE List V5 store in DIR/cvelist up to the latest release, downloading only
what is new (T03), then downloads and checks CISA KEV, FIRST EPSS and the MITRE CWE list into
DIR (T04). The first source that fails stops the run with exit code 1.
--sample uses the fixtures in pipeline/tests/fixtures/{cves,feeds} instead of the network.
build: normalises every CVE record with KEV and EPSS (T05) and checks it against the record
schema; any record that cannot be normalised or fails the schema stops the run with exit code 1.
Writing the static files arrives in T06.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

import jsonschema

from pipeline.models import SCHEMA_VERSION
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


def _build_inputs(
    sample: bool, cache_dir: Path,
) -> tuple[Callable[[], Iterable[dict]], dict, dict]:
    """A function that reads the CVE JSON 5 records (the build reads them twice), KEV records and
    EPSS records: fixtures, or the fetch cache."""
    if sample:
        return (
            load_sample_records,
            parse_kev(FEED_FIXTURE_DIR / kev.FILENAME).records,
            parse_epss(FEED_FIXTURE_DIR / epss.FILENAME).records,
        )
    store = Store(Path(cache_dir) / "cvelist")
    needed = [store.baseline_path, Path(cache_dir) / kev.FILENAME, Path(cache_dir) / epss.FILENAME]
    missing = [p.name for p in needed if not p.is_file()]
    if missing:
        raise BuildError(f"no fetch cache in {cache_dir} (missing {', '.join(missing)}); "
                         "run fetch first")
    return (
        store.iter_records,
        parse_kev(Path(cache_dir) / kev.FILENAME).records,
        parse_epss(Path(cache_dir) / epss.FILENAME).records,
    )


def build(sample: bool, cache_dir: Path = DEFAULT_CACHE_DIR) -> int:
    """Normalise every record and check it against the schema. Files are written in T06."""
    try:
        records, kev_records, epss_records = _build_inputs(sample, cache_dir)
        # Pass 1: vendor and product display names are chosen over the whole data set.
        try:
            vendors = VendorNames.from_records(records())
        except ValueError as exc:
            raise BuildError(f"vendor names: {exc}") from exc
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        counts = {"PUBLISHED": 0, "REJECTED": 0}
        for n, raw in enumerate(records(), start=1):
            try:
                record = normalize(raw, kev_records, epss_records, vendors)
            except ValueError as exc:
                raise BuildError(f"record {n}: {exc}") from exc
            error = next(iter(validator.iter_errors(record)), None)
            if error is not None:
                raise BuildError(f"{record['id']}: record fails the schema: {error.message}")
            counts[record["state"]] += 1
    except (BuildError, FetchError) as exc:
        print(f"build: error: {exc}", file=sys.stderr)
        return 1
    total = sum(counts.values())
    print(f"build: normalised {total} records ({counts['PUBLISHED']} published, "
          f"{counts['REJECTED']} rejected), all valid against schema v{SCHEMA_VERSION}; "
          "files are written in T06")
    return 0


def main(argv: list[str] | None = None, *, client: Client | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pipeline.run", description="CVEpiC data pipeline"
    )
    parser.add_argument("--sample", action="store_true",
                        help="use the test fixtures instead of the network")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR,
                        help="where downloads and fetch state are kept (default: .cache/)")
    parser.add_argument("command", choices=["fetch", "build", "all"])
    args = parser.parse_args(argv)

    if args.command in ("fetch", "all"):
        code = fetch(args.sample, args.cache_dir, client)
        if code:
            return code
    if args.command in ("build", "all"):
        return build(args.sample, args.cache_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
