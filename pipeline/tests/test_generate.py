"""T06: static file generation (DESIGN 6) and size budgets (DESIGN 16.2)."""

import gzip
import json
import random
import string
from pathlib import Path

import pytest

from pipeline import generate
from pipeline.generate import (
    INDEX_MAX_GZIP,
    SHARD_MAX_GZIP,
    SHARD_MAX_RAW,
    VENDOR_MAX_GZIP,
    VENDOR_MAX_RAW,
    BudgetError,
    OutputDirError,
    shard_path,
    write_data,
)

CASES_PATH = Path(__file__).resolve().parent / "fixtures" / "shard-path-cases.json"
CASES = json.loads(CASES_PATH.read_text(encoding="utf-8"))["cases"]
DATE = "2026-12-24"
SOURCES = {"cveList": "cve_2026-12-24_0800Z", "kev": "2026.12.23", "epss": "2026-12-23",
           "cwe": "5.1"}


# --- shardPath ----------------------------------------------------------------

def test_there_are_20_shared_cases():
    assert len(CASES) == 20
    assert sum(c["path"] is None for c in CASES) >= 5


@pytest.mark.parametrize("case", CASES, ids=[repr(c["id"]) for c in CASES])
def test_shard_path_shared_cases(case):
    if case["path"] is None:
        with pytest.raises(ValueError):
            shard_path(case["id"])
    else:
        assert shard_path(case["id"]) == case["path"]


@pytest.mark.parametrize("value", [None, 2021, b"CVE-2021-44228"])
def test_shard_path_rejects_non_strings(value):
    with pytest.raises(ValueError):
        shard_path(value)


def test_budgets_are_the_design_numbers():
    assert SHARD_MAX_RAW == 2_500_000
    assert SHARD_MAX_GZIP == 800_000
    assert INDEX_MAX_GZIP == 1_000_000
    # owner decision 4 (T06): vendor files have the shard budget
    assert (VENDOR_MAX_RAW, VENDOR_MAX_GZIP) == (SHARD_MAX_RAW, SHARD_MAX_GZIP)


# --- helpers ------------------------------------------------------------------

def rec(cve_id, *, published="2024-05-01", state="PUBLISHED", vendor=("Acme", "acme"),
        severity="HIGH", kev=None, engine=None, cwe=(), title=None, description="A bug."):
    rejected = state == "REJECTED"
    return {
        "schemaVersion": 1, "id": cve_id, "title": title or f"Title of {cve_id}",
        "description": description, "published": "" if rejected else published,
        "updated": published, "state": state,
        "cvss": None if rejected or severity is None else {
            "score": 7.5, "severity": severity, "vector": None, "source": "cna"},
        "cwe": list(cwe), "cweSource": "cna" if cwe else None,
        "affected": [] if rejected or vendor is None else [
            {"vendor": vendor[0], "vendorSlug": vendor[1], "product": "Widget",
             "productSlug": "widget", "versions": ""}],
        "kev": kev, "epss": None,
        "engine": engine, "engineSource": "cwe" if engine else None,
        "featured": False, "references": [],
    }


def build(tmp_path, records, featured=()):
    out = tmp_path / "data"
    summary = write_data(records, out, build_date=DATE, sources=SOURCES, featured=list(featured))
    return out, summary


def load(out, rel):
    return json.loads(gzip.decompress((out / rel).read_bytes()))


# --- shards ---------------------------------------------------------------------

def test_shards_hold_full_records_keyed_by_id_in_number_order(tmp_path):
    records = [rec("CVE-2024-1499"), rec("CVE-2024-1002"), rec("CVE-2024-0999"),
               rec("CVE-2023-1001"), rec("CVE-2024-1001", state="REJECTED"), rec("CVE-2024-1500")]
    out, _ = build(tmp_path, records)
    shard = load(out, "cve/2024/2.json.gz")
    assert list(shard) == ["CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1499"]
    assert shard["CVE-2024-1002"] == records[1]
    assert shard["CVE-2024-1001"]["state"] == "REJECTED"   # owner decision C: rejected kept
    assert list(load(out, "cve/2024/1.json.gz")) == ["CVE-2024-0999"]
    assert list(load(out, "cve/2024/3.json.gz")) == ["CVE-2024-1500"]
    assert list(load(out, "cve/2023/2.json.gz")) == ["CVE-2023-1001"]


def test_every_file_is_gzip_compressed_json(tmp_path):
    out, summary = build(tmp_path, [rec("CVE-2024-1001")])
    files = [p for p in out.rglob("*") if p.is_file()]
    assert files and all(p.name.endswith(".json.gz") for p in files)
    for p in files:
        data = p.read_bytes()
        assert data[:2] == b"\x1f\x8b", p   # gzip magic: what the site checks (T09)
        json.loads(gzip.decompress(data))
    assert summary.bytes == sum(p.stat().st_size for p in files)   # bytes deployed
    assert summary.raw_bytes == sum(len(gzip.decompress(p.read_bytes())) for p in files)


def test_files_are_compact_utf8_json(tmp_path):
    out, _ = build(tmp_path, [rec("CVE-2024-1001", title="Überflow — ünïcode")])
    raw = gzip.decompress((out / "cve/2024/2.json.gz").read_bytes())
    assert "Überflow — ünïcode".encode() in raw
    assert b'": ' not in raw and b'", "' not in raw


def _noise(n, seed):
    rnd = random.Random(seed)  # noqa: S311 - incompressible test text, not security
    return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))


def test_a_shard_over_the_raw_budget_fails_the_build(tmp_path):
    # 500 records (one shard) of 5.2 KB each: over 2.5 MB raw
    records = [rec(f"CVE-2024-{1000 + i}", description="a " * 2600) for i in range(500)]
    with pytest.raises(BudgetError, match=r"cve/2024/2\.json\.gz.*raw"):
        build(tmp_path, records)


def test_a_shard_over_the_gzip_budget_fails_the_build(tmp_path):
    # random text does not compress: about 2.0 MB raw (inside), well over 0.8 MB gzip
    records = [rec(f"CVE-2024-{1000 + i}", description=_noise(3600, i)) for i in range(500)]
    with pytest.raises(BudgetError, match=r"cve/2024/2\.json\.gz.*gzip"):
        build(tmp_path, records)


# --- index ----------------------------------------------------------------------

def test_index_rows_for_published_records_only(tmp_path):
    out, summary = build(tmp_path, [
        rec("CVE-2024-1001", kev={"added": "2024-06-01", "due": "2024-06-22"}, engine="sqli"),
        rec("CVE-2024-1002", severity=None, vendor=None, title="x" * 120),
        rec("CVE-2024-1003", state="REJECTED"),
    ])
    index = load(out, "index/2024.json.gz")
    # T12: `engine` (simulation engine or null) feeds Explore's engine / "has simulation" filters
    assert index["fields"] == ["id", "title", "vendor", "severity", "kev", "engine"]
    assert index["rows"][0] == [
        "CVE-2024-1001", "Title of CVE-2024-1001", "Acme", "HIGH", 1, "sqli"]
    assert index["rows"][1][0] == "CVE-2024-1002"
    assert len(index["rows"][1][1]) <= 100 and index["rows"][1][2:] == [None, None, 0, None]
    assert len(index["rows"]) == 2
    assert load(out, "meta.json.gz")["index"] == {"2024": ["index/2024.json.gz"]}


def test_index_budgets_are_the_shard_raw_budget_and_1_mb_gzip():
    assert generate.INDEX_MAX_RAW == SHARD_MAX_RAW   # owner decision after T06
    assert INDEX_MAX_GZIP == 1_000_000


def test_a_year_over_the_raw_budget_is_split_even_when_gzip_is_small(tmp_path):
    # repeated titles compress very well: about 4 MB raw but far under 1 MB gzip
    records = [rec(f"CVE-2025-{10000 + i}", title="a" * 99) for i in range(30000)]
    out, _ = build(tmp_path, records)
    files = load(out, "meta.json.gz")["index"]["2025"]
    assert len(files) >= 2
    ids = []
    for rel in files:
        stored = (out / rel).read_bytes()
        raw = gzip.decompress(stored)
        assert len(raw) <= SHARD_MAX_RAW and len(stored) <= INDEX_MAX_GZIP
        ids += [r[0] for r in json.loads(raw)["rows"]]
    assert ids == [r["id"] for r in records]


def test_a_large_year_is_split_into_parts_within_budget(tmp_path):
    records = [rec(f"CVE-2026-{10000 + i}", title=_noise(100, i)) for i in range(30000)]
    out, _ = build(tmp_path, records)
    files = load(out, "meta.json.gz")["index"]["2026"]
    assert len(files) >= 2
    assert files == [f"index/2026-{n}.json.gz" for n in range(1, len(files) + 1)]
    assert not (out / "index/2026.json.gz").exists()
    ids = []
    for rel in files:
        stored = (out / rel).read_bytes()
        assert len(stored) <= INDEX_MAX_GZIP
        assert len(gzip.decompress(stored)) <= SHARD_MAX_RAW
        part = json.loads(gzip.decompress(stored))
        ids += [r[0] for r in part["rows"]]
    assert ids == [r["id"] for r in records]   # every row once, in ID order


# --- vendors ----------------------------------------------------------------------

def test_vendor_files_list_published_ids_once(tmp_path):
    two = rec("CVE-2024-1001")
    two["affected"].append(dict(two["affected"][0], product="Gadget", productSlug="gadget"))
    out, _ = build(tmp_path, [
        rec("CVE-2024-1500"), two, rec("CVE-2023-9999"),
        rec("CVE-2024-1002", vendor=("Other Co", "otherco")),
        rec("CVE-2024-1003", state="REJECTED"),
    ])
    assert load(out, "vendor/acme.json.gz") == {
        "slug": "acme", "name": "Acme",
        "cves": ["CVE-2023-9999", "CVE-2024-1001", "CVE-2024-1500"],
    }
    assert load(out, "vendor/otherco.json.gz")["cves"] == ["CVE-2024-1002"]
    assert sorted(p.name for p in (out / "vendor").iterdir()) == ["acme.json.gz",
                                                                   "otherco.json.gz"]


def _placeholder(record, products=("Widget",)):
    """Give a record affected entries with no vendor named (vendor and slug null)."""
    record["affected"] = [{"vendor": None, "vendorSlug": None, "product": p,
                           "productSlug": p.lower(), "versions": ""} for p in products]
    return record


def test_records_with_no_vendor_named_get_no_vendor_file(tmp_path):
    mixed = _placeholder(rec("CVE-2024-1002"))
    mixed["affected"].append({"vendor": "Acme", "vendorSlug": "acme", "product": "Gadget",
                              "productSlug": "gadget", "versions": ""})
    out, _ = build(tmp_path, [_placeholder(rec("CVE-2024-1001")), mixed])
    assert sorted(p.name for p in (out / "vendor").iterdir()) == ["acme.json.gz"]
    rows = load(out, "index/2024.json.gz")["rows"]
    assert rows[0][2] is None          # the site shows "Vendor not specified"
    assert rows[1][2] == "Acme"        # the first vendor that is named


def test_a_vendor_over_budget_is_split_by_year(tmp_path, monkeypatch):
    monkeypatch.setattr(generate, "VENDOR_MAX_RAW", 160)
    records = [rec(f"CVE-{y}-{1000 + i}") for y in (2023, 2024) for i in range(4)]
    records.append(rec("CVE-2024-2000", vendor=("Small", "small")))
    out, _ = build(tmp_path, records)
    assert load(out, "vendor/acme.json.gz") == {
        "slug": "acme", "name": "Acme",
        "years": {"2023": {"count": 4, "file": "vendor/acme/2023.json.gz"},
                  "2024": {"count": 4, "file": "vendor/acme/2024.json.gz"}},
    }
    assert load(out, "vendor/acme/2024.json.gz") == {
        "slug": "acme", "name": "Acme", "year": 2024,
        "cves": ["CVE-2024-1000", "CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003"],
    }
    assert "cves" in load(out, "vendor/small.json.gz")   # under budget: one file


def test_a_vendor_year_still_over_budget_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(generate, "VENDOR_MAX_RAW", 60)
    records = [rec(f"CVE-2024-{1000 + i}") for i in range(10)]
    with pytest.raises(BudgetError, match=r"vendor/acme/2024\.json\.gz"):
        build(tmp_path, records)


# --- lists ------------------------------------------------------------------------

def test_kev_list_newest_added_first(tmp_path):
    out, _ = build(tmp_path, [
        rec("CVE-2024-1001", kev={"added": "2024-06-01", "due": "2024-06-22"}),
        rec("CVE-2024-1002", kev={"added": "2024-07-01", "due": "2024-07-22"}),
        rec("CVE-2024-1003", kev={"added": "2024-07-01", "due": "2024-07-22"}),
        rec("CVE-2024-1004"),
    ])
    kev = load(out, "lists/kev.json.gz")["cves"]
    assert [k["id"] for k in kev] == ["CVE-2024-1003", "CVE-2024-1002", "CVE-2024-1001"]
    assert kev[0] == {"id": "CVE-2024-1003", "title": "Title of CVE-2024-1003", "vendor": "Acme",
                      "severity": "HIGH", "added": "2024-07-01", "due": "2024-07-22"}


def test_recent_list_is_the_100_newest_published(tmp_path):
    records = [rec(f"CVE-2024-{1000 + i}", published=f"2024-{1 + i // 28:02d}-{1 + i % 28:02d}")
               for i in range(150)]
    records.append(rec("CVE-2024-9999", state="REJECTED"))
    out, _ = build(tmp_path, records)
    recent = load(out, "lists/recent.json.gz")["cves"]
    assert len(recent) == 100
    assert recent[0]["id"] == "CVE-2024-1149" and recent[-1]["id"] == "CVE-2024-1050"
    assert set(recent[0]) == {"id", "title", "vendor", "severity", "published"}


def test_featured_list_and_flag(tmp_path):
    records = [rec("CVE-2024-6670", engine="sqli"), rec("CVE-2020-11023", engine="xss"),
               rec("CVE-2024-1001")]
    out, _ = build(tmp_path, records, featured=["CVE-2024-6670", "CVE-2020-11023"])
    assert load(out, "lists/featured.json.gz")["cves"] == [
        {"id": "CVE-2024-6670", "title": "Title of CVE-2024-6670", "engine": "sqli"},
        {"id": "CVE-2020-11023", "title": "Title of CVE-2020-11023", "engine": "xss"},
    ]


@pytest.mark.parametrize("featured", [["CVE-2099-0001"], ["CVE-2024-1003"]])
def test_a_featured_id_that_is_missing_or_rejected_fails(tmp_path, featured):
    with pytest.raises(ValueError, match="featured"):
        build(tmp_path, [rec("CVE-2024-1001"), rec("CVE-2024-1003", state="REJECTED")], featured)


# --- trends and meta ------------------------------------------------------------------

def test_trends_count_published_records_per_published_year(tmp_path):
    out, _ = build(tmp_path, [
        rec("CVE-2023-1001", published="2024-01-02", cwe=["CWE-79"], engine="xss",
            kev={"added": "2024-02-01", "due": "2024-02-22"}),
        rec("CVE-2024-1002", published="2024-03-04", severity="CRITICAL", cwe=["CWE-79", "CWE-89"],
            engine="xss"),
        rec("CVE-2024-1003", published="2023-12-31", severity=None),
        rec("CVE-2024-1004", state="REJECTED"),
    ])
    trends = load(out, "stats/trends.json.gz")
    y24 = trends["years"]["2024"]
    assert y24["total"] == 2
    assert y24["severity"] == {"NONE": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 1, "CRITICAL": 1,
                               "unscored": 0}
    assert y24["kev"] == 1
    assert y24["topCwes"] == [["CWE-79", 2], ["CWE-89", 1]]
    assert y24["engines"] == {"xss": 2}
    assert trends["years"]["2023"]["severity"]["unscored"] == 1
    assert trends["kevAddedPerYear"] == {"2024": 1}
    assert sum(y["total"] for y in trends["years"].values()) == 3


def test_meta(tmp_path):
    out, summary = build(tmp_path, [
        rec("CVE-2024-1001", engine="xss", kev={"added": "2024-06-01", "due": "2024-06-22"}),
        rec("CVE-2023-1002"), rec("CVE-2024-1003", state="REJECTED"),
    ])
    meta = load(out, "meta.json.gz")
    assert meta == {
        "schemaVersion": 1, "updated": DATE,
        "totals": {"records": 3, "published": 2, "rejected": 1, "kev": 1, "withEngine": 1},
        "engines": {"xss": 1}, "sources": SOURCES,
        "index": {"2023": ["index/2023.json.gz"], "2024": ["index/2024.json.gz"]},
    }
    assert summary.files == sum(1 for p in out.rglob("*") if p.is_file())


# --- the output directory -----------------------------------------------------------

def test_an_earlier_build_is_replaced(tmp_path):
    out, _ = build(tmp_path, [rec("CVE-2023-1001")])
    write_data([rec("CVE-2024-1001")], out, build_date=DATE, sources=SOURCES, featured=[])
    assert not (out / "cve/2023").exists() and (out / "cve/2024/2.json.gz").is_file()


def test_a_failed_build_leaves_the_earlier_build_untouched(tmp_path):
    out, _ = build(tmp_path, [rec("CVE-2023-1001")])
    before = (out / "meta.json.gz").read_bytes()
    too_big = [rec(f"CVE-2024-{1000 + i}", description="a " * 2600) for i in range(500)]
    with pytest.raises(BudgetError):
        write_data(too_big, out, build_date=DATE, sources=SOURCES, featured=[])
    assert (out / "meta.json.gz").read_bytes() == before and (out / "cve/2023/2.json.gz").is_file()
    # ...and the next build still works
    write_data([rec("CVE-2024-1001")], out, build_date=DATE, sources=SOURCES, featured=[])
    assert (out / "cve/2024/2.json.gz").is_file()


def test_a_directory_that_is_not_a_build_is_never_emptied(tmp_path):
    out = tmp_path / "data"
    out.mkdir()
    (out / "notes.txt").write_text("mine", encoding="utf-8")
    with pytest.raises(OutputDirError):
        write_data([rec("CVE-2024-1001")], out, build_date=DATE, sources=SOURCES, featured=[])
    assert (out / "notes.txt").read_text(encoding="utf-8") == "mine"


def test_vendor_slugs_cannot_escape_the_output_directory(tmp_path):
    with pytest.raises(ValueError, match="slug"):
        build(tmp_path, [rec("CVE-2024-1001", vendor=("Evil", "../../evil"))])


def test_module_never_imports_network_code():
    src = Path(generate.__file__).read_text(encoding="utf-8")
    assert "requests" not in src and "urllib.request" not in src and "socket" not in src


# --- the CWE catalog (T19) ----------------------------------------------------------

CWE_FEED = {
    "CWE-79": {"name": "Improper <b>Neutralization</b> of Input", "kind": "weakness",
               "status": "Stable", "usage": "Allowed", "parents": ["CWE-74"]},
    "CWE-74": {"name": "Injection &amp; Output", "kind": "weakness", "status": "Incomplete",
               "usage": "Discouraged", "parents": []},
    "CWE-264": {"name": "Permissions <script>x</script>", "kind": "grouping",
                "status": "Obsolete", "usage": "Prohibited", "parents": []},
    "CWE-1000": {"name": "Complete Weakness Hierarchy", "kind": "view", "status": "Draft",
                 "usage": "Prohibited", "parents": []},
}


def test_cwe_catalog_has_plain_names_kinds_status_and_parents(tmp_path):
    out = tmp_path / "data"
    write_data([rec("CVE-2024-1001")], out, build_date=DATE, sources=SOURCES, featured=[],
               cwe=CWE_FEED)
    catalog = load(out, "cwe.json.gz")
    assert catalog == {
        "version": "5.1",
        "cwes": {
            "CWE-74": {"name": "Injection & Output", "kind": "weakness", "status": "Incomplete",
                       "parents": []},
            "CWE-79": {"name": "Improper Neutralization of Input", "kind": "weakness",
                       "status": "Stable", "parents": ["CWE-74"]},
            "CWE-264": {"name": "Permissions ‹script›x‹/script›", "kind": "grouping",
                        "status": "Obsolete", "parents": []},
        },
    }
    assert list(catalog["cwes"]) == ["CWE-74", "CWE-79", "CWE-264"]  # number order, no views


def test_cwe_catalog_is_empty_without_a_cwe_feed(tmp_path):
    out, _ = build(tmp_path, [rec("CVE-2024-1001")])
    assert load(out, "cwe.json.gz") == {"version": "5.1", "cwes": {}}


def test_cwe_catalog_refuses_bad_ids(tmp_path):
    with pytest.raises(ValueError):
        write_data([rec("CVE-2024-1001")], tmp_path / "data", build_date=DATE, sources=SOURCES,
                   featured=[], cwe={"CWE-../x": CWE_FEED["CWE-79"]})
