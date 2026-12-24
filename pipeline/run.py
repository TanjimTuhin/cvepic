"""CVEpiC data pipeline command line.

    python -m pipeline.run [--sample] [--cache-dir DIR] {fetch,build,all}

fetch: brings the CVE List V5 store in DIR/cvelist up to the latest release, downloading only
what is new (T03), then downloads and checks CISA KEV, FIRST EPSS and the MITRE CWE list into
DIR (T04). The first source that fails stops the run with exit code 1.
--sample uses the fixtures in pipeline/tests/fixtures/{cves,feeds} instead of the network.
build is still a stub (normalise arrives in T05, files in T06).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pipeline.sources import cwe, epss, kev
from pipeline.sources.cvelist import Client, fetch_cvelist
from pipeline.sources.cwe import fetch_cwe, parse_cwe
from pipeline.sources.epss import fetch_epss, parse_epss
from pipeline.sources.feed import Feed
from pipeline.sources.http import FetchError, HttpClient
from pipeline.sources.kev import fetch_kev, parse_kev

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "cves"
FEED_FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "feeds"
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


def build(sample: bool) -> int:
    print("build: stub, nothing generated yet (normalise arrives in T05, files in T06)")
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
        return build(args.sample)
    return 0


if __name__ == "__main__":
    sys.exit(main())
