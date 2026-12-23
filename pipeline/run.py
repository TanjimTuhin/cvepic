"""CVEpiC data pipeline command line.

    python -m pipeline.run [--sample] {fetch,build,all}

--sample uses the CVE JSON 5 fixtures in pipeline/tests/fixtures/cves instead of the network.
In T02 the steps are stubs; fetching arrives in T03/T04, building in T05/T06.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

FIXTURE_DIR = Path(__file__).resolve().parent / "tests" / "fixtures" / "cves"


def load_sample_records() -> list[dict]:
    """Read every fixture CVE JSON 5 record, sorted by file name."""
    return [
        json.loads(p.read_text(encoding="utf-8")) for p in sorted(FIXTURE_DIR.glob("CVE-*.json"))
    ]


def fetch(sample: bool) -> int:
    if not sample:
        print("fetch: network fetching is not built yet (arrives in T03/T04); "
              "use --sample", file=sys.stderr)
        return 2
    records = load_sample_records()
    print(f"fetch: loaded {len(records)} records from {FIXTURE_DIR.name}/ fixtures")
    return 0


def build(sample: bool) -> int:
    print("build: stub, nothing generated yet (normalise arrives in T05, files in T06)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pipeline.run", description="CVEpiC data pipeline"
    )
    parser.add_argument("--sample", action="store_true",
                        help="use the test fixtures instead of the network")
    parser.add_argument("command", choices=["fetch", "build", "all"])
    args = parser.parse_args(argv)

    if args.command in ("fetch", "all"):
        code = fetch(args.sample)
        if code:
            return code
    if args.command in ("build", "all"):
        return build(args.sample)
    return 0


if __name__ == "__main__":
    sys.exit(main())
