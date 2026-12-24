"""T07: the validate step checks a built data folder before it is deployed."""

import gzip
import json
import shutil
from pathlib import Path

import pytest

from pipeline.validate import (
    COUNT_DROP_MAX,
    FAIL_BYTES,
    MB,
    WARN_BYTES,
    check_count,
    deploy_bytes,
    size_verdict,
    validate_data,
)

GOLDEN = Path(__file__).resolve().parent / "golden" / "data"
TODAY = "2026-12-24"  # the golden snapshot's build date
GOLDEN_RECORDS = 15


@pytest.fixture
def data(tmp_path):
    out = tmp_path / "data"
    shutil.copytree(GOLDEN, out)
    return out


def read(path):
    return json.loads(gzip.decompress(path.read_bytes()))


def write(path, value):
    path.write_bytes(gzip.compress(json.dumps(value).encode("utf-8"), mtime=0))


def errors(out, today=TODAY):
    return validate_data(out, today=today).errors


# --- a good build passes ------------------------------------------------------

def test_the_golden_build_passes(data):
    report = validate_data(data, today=TODAY)
    assert report.errors == []
    assert report.records == GOLDEN_RECORDS
    assert report.files == len([p for p in GOLDEN.rglob("*") if p.is_file()])


def test_validation_never_changes_the_files(data):
    before = {p: p.read_bytes() for p in data.rglob("*") if p.is_file()}
    validate_data(data, today=TODAY)
    assert {p: p.read_bytes() for p in data.rglob("*") if p.is_file()} == before


# --- a deliberately broken file fails -----------------------------------------

def _break_shard_record(out):
    path = out / "cve/2021/83.json.gz"
    shard = read(path)
    shard["CVE-2021-41773"]["cvss"] = {"score": "high"}
    write(path, shard)


def _break_index_row(out):
    path = out / "index/2021.json.gz"
    index = read(path)
    index["rows"][0][4] = "yes"
    write(path, index)


def _break_index_engine(out):
    path = out / "index/2021.json.gz"
    index = read(path)
    index["rows"][0][5] = "<b>sqli</b>"  # T12: engine is a slug or null
    write(path, index)


def _break_vendor(out):
    path = out / "vendor/microsoft.json.gz"
    vendor = read(path)
    vendor["cves"] = ["not-an-id"]
    write(path, vendor)


def _break_list(out):
    path = out / "lists/kev.json.gz"
    kev = read(path)
    del kev["cves"][0]["added"]
    write(path, kev)


def _break_trends(out):
    path = out / "stats/trends.json.gz"
    trends = read(path)
    trends["years"]["2021"]["total"] = -1
    write(path, trends)


def _break_meta(out):
    path = out / "meta.json.gz"
    meta = read(path)
    meta["schemaVersion"] = 2
    write(path, meta)


def _corrupt_gzip(out):
    path = out / "lists/recent.json.gz"
    path.write_bytes(path.read_bytes()[:-12])


def _plain_json_where_gzip_is_expected(out):
    path = out / "lists/featured.json.gz"
    path.write_bytes(gzip.decompress(path.read_bytes()))


def _not_json(out):
    (out / "stats/trends.json.gz").write_bytes(gzip.compress(b"{not json", mtime=0))


def _missing_meta(out):
    (out / "meta.json.gz").unlink()


def _record_in_the_wrong_shard(out):
    src, dst = out / "cve/2021/83.json.gz", out / "cve/2021/0.json.gz"
    write(dst, read(src))
    src.unlink()


def _key_that_is_not_the_record_id(out):
    path = out / "cve/2021/83.json.gz"
    shard = read(path)
    shard["CVE-2021-41774"] = shard.pop("CVE-2021-41773")
    write(path, shard)


def _index_file_listed_but_missing(out):
    (out / "index/2021.json.gz").unlink()


def _index_file_not_listed(out):
    write(out / "index/2021-2.json.gz", read(out / "index/2021.json.gz"))


def _totals_differ_from_the_shards(out):
    path = out / "meta.json.gz"
    meta = read(path)
    meta["totals"]["records"] += 1
    write(path, meta)


def _unexpected_file(out):
    (out / "notes.txt").write_text("hello", encoding="utf-8")


BREAKAGES = {
    "shard record fails the record schema": (_break_shard_record, "cve/2021/83.json.gz"),
    "index row": (_break_index_row, "index/2021.json.gz"),
    "index row engine": (_break_index_engine, "index/2021.json.gz"),
    "vendor file": (_break_vendor, "vendor/microsoft.json.gz"),
    "kev list": (_break_list, "lists/kev.json.gz"),
    "trends": (_break_trends, "stats/trends.json.gz"),
    "meta": (_break_meta, "meta.json.gz"),
    "corrupt gzip": (_corrupt_gzip, "lists/recent.json.gz"),
    "plain JSON, not gzip": (_plain_json_where_gzip_is_expected, "lists/featured.json.gz"),
    "not JSON": (_not_json, "stats/trends.json.gz"),
    "missing meta": (_missing_meta, "meta.json.gz"),
    "record in the wrong shard": (_record_in_the_wrong_shard, "cve/2021/0.json.gz"),
    "shard key is not the record id": (_key_that_is_not_the_record_id, "CVE-2021-41774"),
    "index file listed but missing": (_index_file_listed_but_missing, "index/2021.json.gz"),
    "index file not listed": (_index_file_not_listed, "index/2021-2.json.gz"),
    "totals differ from the shards": (_totals_differ_from_the_shards, "totals"),
    "unexpected file": (_unexpected_file, "notes.txt"),
}


@pytest.mark.parametrize("name", BREAKAGES)
def test_a_deliberately_broken_file_fails_validation(data, name):
    breakage, mentioned = BREAKAGES[name]
    breakage(data)
    found = errors(data)
    assert found, f"{name}: validation passed"
    assert any(mentioned in e for e in found), found


def test_a_missing_data_folder_fails(tmp_path):
    assert errors(tmp_path / "nope")


def test_build_date_must_be_today(data):
    found = errors(data, today="2026-12-25")
    assert len(found) == 1 and "2026-12-24" in found[0] and "2026-12-25" in found[0]


# --- record count against yesterday's ----------------------------------------

def test_count_drop_limit_is_half_a_percent():
    assert COUNT_DROP_MAX == 0.005


@pytest.mark.parametrize("current, previous", [
    (100_000, 100_000), (100_001, 100_000), (99_500, 100_000),
])
def test_a_count_within_the_limit_passes(current, previous):
    assert check_count(current, previous) is None


@pytest.mark.parametrize("current, previous", [(99_499, 100_000), (0, 10)])
def test_a_count_more_than_half_a_percent_lower_fails(current, previous):
    message = check_count(current, previous)
    assert message and f"{current:,}" in message and f"{previous:,}" in message


def test_validate_data_applies_the_count_check(data):
    assert validate_data(data, today=TODAY, previous_count=GOLDEN_RECORDS).errors == []
    found = validate_data(data, today=TODAY, previous_count=GOLDEN_RECORDS + 1).errors
    assert len(found) == 1 and "lower" in found[0]


def test_no_previous_count_skips_the_check_with_a_notice(data):
    report = validate_data(data, today=TODAY, previous_count=None)
    assert report.errors == []
    assert any("no previous record count" in n for n in report.notices)


# --- deploy size ----------------------------------------------------------------

def test_size_limits_are_800_and_900_decimal_megabytes():
    assert MB == 1_000_000
    assert (WARN_BYTES, FAIL_BYTES) == (800 * MB, 900 * MB)


def test_799_mb_passes_quietly():
    assert size_verdict(799 * MB) == ("ok", None)


def test_801_mb_warns():
    level, message = size_verdict(801 * MB)
    assert level == "warn" and "801" in message and "800" in message


def test_901_mb_fails():
    level, message = size_verdict(901 * MB)
    assert level == "fail" and "901" in message and "900" in message


@pytest.mark.parametrize("size, level", [
    (WARN_BYTES, "ok"), (WARN_BYTES + 1, "warn"), (FAIL_BYTES, "warn"), (FAIL_BYTES + 1, "fail"),
])
def test_size_limits_at_the_edges(size, level):
    assert size_verdict(size)[0] == level


def test_deploy_bytes_counts_stored_bytes_of_every_file(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "x.json.gz").write_bytes(b"\x1f\x8b" + b"0" * 98)
    (tmp_path / "index.html").write_bytes(b"1" * 50)
    assert deploy_bytes(tmp_path) == 150


def test_validate_data_reports_the_deployed_bytes(data):
    report = validate_data(data, today=TODAY)
    assert report.deployed_bytes == sum(p.stat().st_size for p in data.rglob("*") if p.is_file())
    assert report.size_level == "ok"


# --- vendors split by year: the index and its year files agree (review fix) ---

def _split_vendor(out, *, count=2, write_year=True, extra_year=False):
    write(out / "vendor/acme.json.gz", {"slug": "acme", "name": "Acme",
          "years": {"2024": {"count": count, "file": "vendor/acme/2024.json.gz"}}})
    (out / "vendor/acme").mkdir()
    if write_year:
        write(out / "vendor/acme/2024.json.gz", {"slug": "acme", "name": "Acme", "year": 2024,
              "cves": ["CVE-2024-0001", "CVE-2024-0002"]})
    if extra_year:
        write(out / "vendor/acme/2023.json.gz", {"slug": "acme", "name": "Acme", "year": 2023,
              "cves": ["CVE-2023-0001"]})


def test_a_consistent_split_vendor_passes(data):
    _split_vendor(data)
    assert errors(data) == []


@pytest.mark.parametrize("kwargs, mentioned", [
    ({"write_year": False}, "vendor/acme/2024.json.gz: listed in vendor/acme.json.gz but missing"),
    ({"count": 3}, "vendor/acme/2024.json.gz: holds 2 CVEs, vendor/acme.json.gz says 3"),
    ({"extra_year": True}, "vendor/acme/2023.json.gz: not listed in vendor/acme.json.gz"),
])
def test_a_split_vendor_that_disagrees_with_its_year_files_fails(data, kwargs, mentioned):
    _split_vendor(data, **kwargs)
    assert mentioned in errors(data)


def test_a_year_file_must_match_its_path(data):
    _split_vendor(data)
    path = data / "vendor/acme/2024.json.gz"
    year = read(path)
    year["year"] = 2023
    write(path, year)
    assert "vendor/acme/2024.json.gz: holds slug acme year 2023" in errors(data)


# --- the CWE catalog (T19) ----------------------------------------------------------

def test_golden_build_has_a_valid_cwe_catalog(data):
    catalog = read(data / "cwe.json.gz")
    assert catalog["version"] and len(catalog["cwes"]) > 10
    assert errors(data) == []


def test_a_broken_cwe_catalog_fails(data):
    catalog = read(data / "cwe.json.gz")
    catalog["cwes"]["CWE-79"]["parents"] = ["not a CWE"]
    write(data / "cwe.json.gz", catalog)
    assert any("cwe.json.gz" in e for e in errors(data))
