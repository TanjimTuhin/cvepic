"""T06: the sample build output matches the committed golden snapshot.

Files are compared after decompression (the JSON byte for byte), so a different zlib version
cannot break the test; each file must also be a gzip stream.

The snapshot is test data built from the fixture records only (owner decision G, T06); real
generated data is never committed. After an intended change, refresh it with:

    python -m pipeline.run --sample build --out pipeline/tests/golden/data --date 2026-12-24

and review the diff before committing.
"""

import gzip
from pathlib import Path

from pipeline import run

GOLDEN = Path(__file__).resolve().parent / "golden" / "data"
DATE = "2026-12-24"


def _tree(root: Path) -> dict[str, bytes]:
    out = {}
    for p in root.rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            assert data[:2] == b"\x1f\x8b", f"{p} is not gzip"
            out[p.relative_to(root).as_posix()] = gzip.decompress(data)
    return out


def test_sample_build_matches_the_golden_snapshot(tmp_path, capsys):
    out = tmp_path / "build" / "data"
    assert run.main(["--sample", "build", "--out", str(out), "--date", DATE]) == 0
    got, want = _tree(out), _tree(GOLDEN)
    assert want, "golden snapshot is missing"
    assert sorted(got) == sorted(want)
    changed = [name for name in want if got[name] != want[name]]
    assert not changed, f"files differ from the golden snapshot: {changed}"


def test_golden_snapshot_has_every_file_kind():
    names = set(_tree(GOLDEN))
    for name in ("meta.json.gz", "lists/kev.json.gz", "lists/recent.json.gz",
                 "lists/featured.json.gz", "stats/trends.json.gz", "cve/2021/83.json.gz",
                 "index/2021.json.gz", "vendor/microsoft.json.gz", "cwe.json.gz"):
        assert name in names, name


def test_no_vendor_file_for_records_that_name_no_vendor():
    names = set(_tree(GOLDEN))
    assert not any(n.startswith(("vendor/n-a", "vendor/unknown")) for n in names)
