"""The CVE record JSON Schema (DESIGN §6, §16) accepts good records and rejects bad ones."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schema" / "cve.schema.json"


@pytest.fixture(scope="module")
def validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator(schema)


VALID = {
    "schemaVersion": 1,
    "id": "CVE-2021-41773",
    "title": "Path traversal and file disclosure vulnerability in Apache HTTP Server 2.4.49",
    "description": "A flaw was found in a change made to path normalization in Apache HTTP Server.",
    "published": "2021-10-05",
    "updated": "2024-08-04",
    "state": "PUBLISHED",
    "cvss": {
        "score": 7.5,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "source": "adp",
    },
    "cwe": ["CWE-22"],
    "cweSource": "cna",
    "affected": [
        {"vendor": "Apache Software Foundation", "vendorSlug": "apachesoftwarefoundation",
         "product": "Apache HTTP Server", "productSlug": "apachehttpserver",
         "versions": "2.4.49"}
    ],
    "kev": {"added": "2021-11-03", "due": "2021-11-17"},
    "epss": {"score": 0.94, "percentile": 0.99},
    "engine": "traversal",
    "engineSource": "cwe",
    "featured": True,
    "references": ["https://httpd.apache.org/security/vulnerabilities_24.html"],
}

VALID_REJECTED = {
    "schemaVersion": 1,
    "id": "CVE-2020-12345",
    "title": "",
    "description": "Rejected reason: this candidate was withdrawn by its CNA.",
    "published": "",
    "updated": "2021-01-01",
    "state": "REJECTED",
    "cvss": None,
    "cwe": [],
    "cweSource": None,
    "affected": [],
    "kev": None,
    "epss": None,
    "engine": None,
    "engineSource": None,
    "featured": False,
    "references": [],
}


def test_schema_is_a_valid_draft_2020_12_schema():
    Draft202012Validator.check_schema(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def test_hand_written_published_record_is_valid(validator):
    assert list(validator.iter_errors(VALID)) == []


def test_rejected_record_with_nulls_is_valid(validator):
    assert list(validator.iter_errors(VALID_REJECTED)) == []


def test_record_with_adp_cwe_is_valid(validator):
    rec = copy.deepcopy(VALID)
    rec["cweSource"] = "adp"
    assert list(validator.iter_errors(rec)) == []


def test_record_without_score_is_valid(validator):
    rec = copy.deepcopy(VALID)
    rec["cvss"] = None
    assert list(validator.iter_errors(rec)) == []


def _mutate(path, value):
    rec = copy.deepcopy(VALID)
    target = rec
    for key in path[:-1]:
        target = target[key]
    if value is _DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return rec


_DELETE = object()

INVALID = {
    "bad id format": _mutate(["id"], "CVE-21-1"),
    "missing id": _mutate(["id"], _DELETE),
    "http reference": _mutate(["references"], ["http://example.com/advisory"]),
    "javascript reference": _mutate(["references"], ["javascript:alert(1)"]),
    "cvss score above 10": _mutate(["cvss", "score"], 11),
    "unknown cvss source (nvd)": _mutate(["cvss", "source"], "nvd"),
    "unknown extra field": {**VALID, "exploit": "https://example.com"},
    "wrong schemaVersion": _mutate(["schemaVersion"], 2),
    "engine without engineSource": _mutate(["engineSource"], None),
    "engineSource without engine": {**VALID, "engine": None},
    "bad engineSource": _mutate(["engineSource"], "guess"),
    "bad cwe id": _mutate(["cwe"], ["NVD-CWE-noinfo"]),
    "bad state": _mutate(["state"], "RESERVED"),
    "bad date": _mutate(["published"], "05/10/2021"),
    "epss above 1": _mutate(["epss", "score"], 1.5),
    "unknown cweSource (nvd)": _mutate(["cweSource"], "nvd"),
    "cwe list without cweSource": _mutate(["cweSource"], None),
    "cweSource with empty cwe list": _mutate(["cwe"], []),
    "missing cweSource": _mutate(["cweSource"], _DELETE),
    "missing vendorSlug": _mutate(["affected", 0, "vendorSlug"], _DELETE),
    "missing productSlug": _mutate(["affected", 0, "productSlug"], _DELETE),
    "empty vendorSlug": _mutate(["affected", 0, "vendorSlug"], ""),
    "uppercase vendorSlug": _mutate(["affected", 0, "vendorSlug"], "Apache"),
    "vendorSlug with a space": _mutate(["affected", 0, "vendorSlug"], "apache foundation"),
    "vendorSlug with a slash": _mutate(["affected", 0, "vendorSlug"], "../apache"),
    "vendorSlug with a dot": _mutate(["affected", 0, "vendorSlug"], "apache.org"),
    "vendorSlug with leading hyphen": _mutate(["affected", 0, "vendorSlug"], "-apache"),
    "vendorSlug with double hyphen": _mutate(["affected", 0, "vendorSlug"], "a--b"),
    "productSlug non-ascii": _mutate(["affected", 0, "productSlug"], "caf\u00e9"),
    "vendor null but vendorSlug set": _mutate(["affected", 0, "vendor"], None),
    "vendorSlug null but vendor set": _mutate(["affected", 0, "vendorSlug"], None),
    "product null but productSlug set": _mutate(["affected", 0, "product"], None),
    "productSlug null but product set": _mutate(["affected", 0, "productSlug"], None),
}


def test_placeholder_product_with_null_name_and_slug_is_valid(validator):
    rec = _mutate(["affected", 0, "product"], None)
    rec["affected"][0]["productSlug"] = None
    assert list(validator.iter_errors(rec)) == []


def test_placeholder_vendor_with_null_name_and_slug_is_valid(validator):
    rec = _mutate(["affected", 0, "vendor"], None)
    rec["affected"][0]["vendorSlug"] = None
    assert list(validator.iter_errors(rec)) == []


@pytest.mark.parametrize("name", INVALID)
def test_invalid_record_is_rejected(validator, name):
    assert list(validator.iter_errors(INVALID[name])), f"schema accepted: {name}"
