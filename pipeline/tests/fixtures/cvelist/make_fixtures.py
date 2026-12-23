"""Rebuild the small CVE List V5 release zips used by the T03 tests.

    python pipeline/tests/fixtures/cvelist/make_fixtures.py

The zips copy the layout of the real cvelistV5 release assets (checked 2026-12-23):
the baseline is a zip holding one zip (`cves/<year>/<n>xxx/CVE-*.json` plus non-CVE files),
and every delta zip holds `deltaCves/CVE-*.json`. Record contents come from ../cves/.
Fixed timestamps keep the output byte-for-byte reproducible.
"""

from __future__ import annotations

import copy
import io
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CVES = HERE.parent / "cves"
STAMP = (2026, 12, 20, 0, 0, 0)


def record(cve_id: str, updated: str | None = None) -> dict:
    data = json.loads((CVES / f"{cve_id}.json").read_text(encoding="utf-8"))
    if updated:
        data = copy.deepcopy(data)
        data["cveMetadata"]["dateUpdated"] = updated
    return data


def baseline_path(cve_id: str) -> str:
    year, num = cve_id.split("-")[1:]
    return f"cves/{year}/{num[:-3]}xxx/{cve_id}.json"


def zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(zipfile.ZipInfo(name, STAMP), data)
    return buf.getvalue()


def as_json(data: dict) -> bytes:
    return json.dumps(data, indent=2).encode("utf-8")


def delta(records: list[dict]) -> bytes:
    return zip_bytes({f"deltaCves/{r['cveMetadata']['cveId']}.json": as_json(r) for r in records})


def main() -> None:
    inner = zip_bytes({
        "cves/deltaLog.json": b"[]",
        "cves/delta.json": b"{}",
        **{baseline_path(i): as_json(record(i))
           for i in ("CVE-2020-11023", "CVE-2021-41773", "CVE-2024-6670")},
    })
    files = {
        # Day 1 (2026-12-20): midnight baseline, an hourly delta, and the end-of-day delta.
        "2026-12-20_all_CVEs_at_midnight.zip.zip": zip_bytes({"cves.zip": inner}),
        "2026-12-20_delta_CVEs_at_1300Z.zip": delta([
            record("CVE-2024-6670", updated="2026-12-20T12:00:00.000Z"),
            record("CVE-2023-34362"),
        ]),
        "2026-12-20_delta_CVEs_at_end_of_day.zip": delta([
            record("CVE-2024-6670", updated="2026-12-20T12:00:00.000Z"),
            record("CVE-2023-34362"),
            record("CVE-2025-4123"),
        ]),
        # Day 2 (2026-12-21): an hourly delta that updates a baseline record.
        "2026-12-21_delta_CVEs_at_0900Z.zip": delta([
            record("CVE-2021-41773", updated="2026-12-21T08:30:00.000Z"),
        ]),
        # Like the real 0000Z release: a delta with no records.
        "empty_delta.zip": zip_bytes({}),
        # Broken inputs.
        "bad_json_delta.zip": zip_bytes({"deltaCves/CVE-2099-0001.json": b"{not json"}),
        "baseline_without_inner_zip.zip.zip": zip_bytes({"readme.txt": b"no inner zip"}),
    }
    good = files["2026-12-20_delta_CVEs_at_1300Z.zip"]
    files["truncated.zip"] = good[: len(good) // 2]
    # Same length as a good zip, one byte of compressed data flipped: fails the CRC check.
    flipped = bytearray(good)
    flipped[60] ^= 0xFF
    files["bad_crc.zip"] = bytes(flipped)

    for name, data in files.items():
        (HERE / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
