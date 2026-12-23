"""CVEpiC data pipeline command line.

    python -m pipeline.run [--sample] [--cache-dir DIR] {fetch,build,all}

fetch: brings the CVE List V5 store in DIR/cvelist up to the latest release, downloading only
what is new (T03). KEV, EPSS and CWE fetchers arrive in T04.
--sample uses the CVE JSON 5 fixtures in pipeline/tests/fixtures/cves instead of the network.
build is still a stub (normalise arrives in T05, files in T06).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pipeline.sources.cvelist import Client, fetch_cvelist
from pipeline.sources.http import FetchError, HttpClient

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "cves"
DEFAULT_CACHE_DIR = REPO_ROOT / ".cache"


def load_sample_records() -> list[dict]:
    """Read every fixture CVE JSON 5 record, sorted by file name."""
    return [
        json.loads(p.read_text(encoding="utf-8")) for p in sorted(FIXTURE_DIR.glob("CVE-*.json"))
    ]


def fetch(sample: bool, cache_dir: Path, client: Client | None = None) -> int:
    if sample:
        records = load_sample_records()
        print(f"fetch: loaded {len(records)} records from {FIXTURE_DIR.name}/ fixtures")
        return 0
    try:
        result = fetch_cvelist(cache_dir, client if client is not None else HttpClient())
    except FetchError as exc:
        print(f"fetch: error: {exc}", file=sys.stderr)
        return 1
    if result.up_to_date:
        print(f"fetch: CVE List up to date at {result.release}; nothing downloaded")
    else:
        print(f"fetch: CVE List updated to {result.release}; downloaded "
              f"{len(result.downloaded)} file(s): {', '.join(result.downloaded)}")
    print("fetch: KEV, EPSS and CWE fetchers are not built yet (T04)")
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
