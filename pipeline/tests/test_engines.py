"""T06: CWE -> engine mapping (engines/cwe-map.json, CWE parents as fallback, then inference)."""

import json
import re

import pytest

from pipeline import engines
from pipeline.engines import (
    CWE_MAP_PATH,
    engine_from_cwes,
    load_cwe_map,
    map_engine,
)
from pipeline.normalize import normalize
from pipeline.run import load_sample_feeds, load_sample_records
from pipeline.vendors import VendorNames

CWE_MAP = load_cwe_map()

# Owner decision A (start of T06): all nine planned engines, named as in the data spike.
APPROVED_ENGINES = {
    "sqli", "xss", "traversal", "cmdi", "auth-idor", "memory-overflow", "uaf", "ssrf",
    "deserialization",
}


# --- the map file -------------------------------------------------------------

def test_map_file_has_the_approved_engines_and_core_cwes():
    data = json.loads(CWE_MAP_PATH.read_text(encoding="utf-8"))
    assert set(data["engines"]) == APPROVED_ENGINES
    # DESIGN 8.2 core CWEs
    assert data["engines"]["sqli"] == ["CWE-89"]
    assert data["engines"]["xss"] == ["CWE-79"]
    assert data["engines"]["traversal"] == ["CWE-22"]
    assert set(data["engines"]["cmdi"]) == {"CWE-77", "CWE-78"}
    assert set(data["engines"]["auth-idor"]) == {"CWE-287", "CWE-639", "CWE-862"}
    assert data["engines"]["ssrf"] == ["CWE-918"]
    assert set(data["engines"]["deserialization"]) == {"CWE-502", "CWE-917"}
    assert set(data["engines"]["memory-overflow"]) == {"CWE-787", "CWE-120", "CWE-125"}
    assert data["engines"]["uaf"] == ["CWE-416"]


def test_engine_names_match_the_record_schema_pattern():
    assert all(re.match(r"^[a-z][a-z0-9-]*$", e) for e in set(CWE_MAP.values()))


def test_the_pipeline_never_writes_into_engines():
    src = (engines.__file__ and open(engines.__file__, encoding="utf-8").read())
    assert "write_text" not in src and "write_bytes" not in src and '"w"' not in src


@pytest.mark.parametrize(("content", "message"), [
    ("[]", "object"),
    ('{"engines": []}', "engines"),
    ('{"engines": {"SQLi": ["CWE-89"]}}', "engine name"),
    ('{"engines": {"sqli": ["89"]}}', "CWE ID"),
    ('{"engines": {"sqli": []}}', "non-empty"),
    ('{"engines": {"sqli": ["CWE-89"], "xss": ["CWE-89"]}}', "more than one engine"),
    ('{"engines": {"sqli": ["CWE-89", "CWE-89"]}}', "more than one engine"),
    ('{"engines": {"sqli": ["CWE-89"]}, "extra": 1}', "unknown key"),
])
def test_bad_map_files_are_rejected(tmp_path, content, message):
    p = tmp_path / "map.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_cwe_map(p)


# --- CWE and CWE parent rules -------------------------------------------------

PARENTS = {
    "CWE-23": ["CWE-22"],            # relative path traversal -> traversal
    "CWE-24": ["CWE-23"],            # two levels up
    "CWE-80": ["CWE-79"],
    "CWE-564": ["CWE-89"],
    "CWE-22": ["CWE-706", "CWE-668"],
    "CWE-9001": ["CWE-22", "CWE-79"],  # synthetic: two mapped parents at the same distance
    "CWE-9002": ["CWE-9003", "CWE-89"],  # synthetic: nearest mapped parent wins
    "CWE-9003": ["CWE-79"],
    "CWE-9004": ["CWE-9004"],          # synthetic: a cycle must not hang
    "CWE-284": [],
}


@pytest.mark.parametrize(("cwes", "expected"), [
    (["CWE-89"], ("sqli", "cwe")),
    (["CWE-601", "CWE-79"], ("xss", "cwe")),           # first CWE that maps
    (["CWE-79", "CWE-89"], ("xss", "cwe")),            # first in the record's order wins
    (["CWE-23"], ("traversal", "cwe-parent")),
    (["CWE-24"], ("traversal", "cwe-parent")),         # grandparent
    (["CWE-23", "CWE-89"], ("sqli", "cwe")),           # a direct match beats a parent match
    (["CWE-9001"], None),                              # ambiguous parents: nothing
    (["CWE-9001", "CWE-80"], ("xss", "cwe-parent")),   # ...then the next CWE is tried
    (["CWE-9002"], ("sqli", "cwe-parent")),            # distance 1 beats distance 2
    (["CWE-9004"], None),
    (["CWE-284"], None),
    (["CWE-99999"], None),                             # not in the CWE list
    ([], None),
])
def test_engine_from_cwes(cwes, expected):
    assert engine_from_cwes(cwes, CWE_MAP, PARENTS) == expected


# --- the whole rule on a record -------------------------------------------------

def _rec(cwe=(), description="", products=(), state="PUBLISHED"):
    return {
        "id": "CVE-2099-0001", "state": state, "cwe": list(cwe), "description": description,
        "affected": [{"vendor": "v", "vendorSlug": "v", "product": p, "productSlug": "p",
                      "versions": ""} for p in products],
    }


@pytest.mark.parametrize(("record", "expected"), [
    # a CWE match always wins over inference, even when the description names another class
    (_rec(["CWE-79"], "SQL injection in the login form."), ("xss", "cwe")),
    (_rec(["CWE-23"], "Cross-site scripting in the search page."), ("traversal", "cwe-parent")),
    # no CWE, or CWEs that map to nothing: inference
    (_rec([], "SQL injection in the login form."), ("sqli", "inferred")),
    (_rec(["CWE-20"], "Improper input validation leads to SQL injection."), ("sqli", "inferred")),
    (_rec([], "Information disclosure."), (None, None)),
    # a rejected record gets no engine
    (_rec([], "SQL injection.", state="REJECTED"), (None, None)),
])
def test_map_engine(record, expected):
    assert map_engine(record, CWE_MAP, PARENTS) == expected


# --- every fixture ------------------------------------------------------------

EXPECTED_FIXTURES = {
    "CVE-2000-1248": (None, None),                  # rejected
    "CVE-2018-0845": (None, None),                  # no CWE, no keyword
    "CVE-2019-5418": ("traversal", "cwe"),
    "CVE-2020-11023": ("xss", "cwe"),
    "CVE-2021-22674": ("traversal", "cwe-parent"),  # CWE-23 -> CWE-22
    "CVE-2021-24869": ("sqli", "inferred"),         # no CWE, "SQL injection"
    "CVE-2021-41773": ("traversal", "cwe"),
    "CVE-2022-38334": (None, None),                 # no CWE, "stack overflow" is detect-only
    "CVE-2022-38476": ("uaf", "cwe"),               # ADP CWE-416
    "CVE-2022-39044": (None, None),
    "CVE-2023-34362": ("sqli", "cwe"),              # MOVEit: ADP CWE-89 (DESIGN 16.9)
    "CVE-2024-38204": (None, None),                 # CWE-284, a pillar: no engine
    "CVE-2024-38292": ("traversal", "cwe"),
    "CVE-2024-6670": ("sqli", "cwe"),
    "CVE-2025-4123": ("xss", "cwe"),                # CWE-79 before CWE-601
}


def test_engine_source_is_correct_for_every_fixture():
    raws = load_sample_records()
    kev, epss, cwe = load_sample_feeds()
    parents = {k: v["parents"] for k, v in cwe.records.items()}
    vendors = VendorNames.from_records(raws)
    got = {}
    for raw in raws:
        rec = normalize(raw, kev.records, epss.records, vendors)
        got[rec["id"]] = map_engine(rec, CWE_MAP, parents)
    assert got == EXPECTED_FIXTURES


def test_a_null_product_is_ignored_by_inference():
    record = _rec([], "SQL injection in the login form.")
    record["affected"] = [{"vendor": None, "vendorSlug": None, "product": None,
                           "productSlug": None, "versions": ""}]
    assert map_engine(record, CWE_MAP, PARENTS) == ("sqli", "inferred")
