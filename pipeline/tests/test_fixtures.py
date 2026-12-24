"""The CVE JSON 5 fixtures cover every case T02 asks for, and each claim is checked."""

import json
import re
from pathlib import Path

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "cves"
MANIFEST = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
RECORDS = {
    p.stem: json.loads(p.read_text(encoding="utf-8"))
    for p in sorted(FIXTURE_DIR.glob("CVE-*.json"))
}

KEV_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "feeds" / "kev.json"
KEV_IDS = {
    v["cveID"]
    for v in json.loads(KEV_FIXTURE.read_text(encoding="utf-8"))["vulnerabilities"]
}

REQUIRED_FEATURES = {
    "no-cwe", "several-cwes", "no-cvss", "cna-cvss", "html-in-description",
    "rejected", "long-description", "kev",
}
LONG_DESCRIPTION = 1500  # characters
HTML_RE = re.compile(r"<\s*/?\s*[a-zA-Z][^>]*>")


def _cna(rec):
    return rec["containers"]["cna"]


def _cwe_ids(rec):
    containers = [_cna(rec), *rec["containers"].get("adp", [])]
    return {
        d.get("cweId")
        for c in containers
        for pt in c.get("problemTypes", [])
        for d in pt.get("descriptions", [])
        if d.get("cweId", "").startswith("CWE-")
    }


def _has_cvss(container):
    return any(
        k.startswith("cvssV") for m in container.get("metrics", []) for k in m
    )


def _description(rec):
    cna = _cna(rec)
    return " ".join(d.get("value", "") for d in cna.get("descriptions", []))


def test_fixture_count_in_range():
    assert 10 <= len(RECORDS) <= 15


def test_manifest_lists_exactly_the_fixture_files():
    assert set(MANIFEST["records"]) == set(RECORDS)


@pytest.mark.parametrize("cve_id", sorted(RECORDS))
def test_file_name_matches_cve_id(cve_id):
    assert RECORDS[cve_id]["cveMetadata"]["cveId"] == cve_id
    assert RECORDS[cve_id]["dataType"] == "CVE_RECORD"


def test_fixtures_not_tagged_kev_are_not_in_kev():
    tagged = {cid for cid, e in MANIFEST["records"].items() if "kev" in e["features"]}
    assert (set(RECORDS) & KEV_IDS) == tagged


def test_every_required_feature_is_covered():
    covered = {f for entry in MANIFEST["records"].values() for f in entry["features"]}
    missing = REQUIRED_FEATURES - covered
    assert not missing, f"no fixture covers: {sorted(missing)}"


CHECKS = {
    "no-cwe": lambda r: not _cwe_ids(r),
    "several-cwes": lambda r: len(_cwe_ids(r)) >= 2,
    "no-cvss": lambda r: not _has_cvss(_cna(r))
    and not any(_has_cvss(a) for a in r["containers"].get("adp", [])),
    "cna-cvss": lambda r: _has_cvss(_cna(r)),
    "adp-only-cvss": lambda r: not _has_cvss(_cna(r))
    and any(_has_cvss(a) for a in r["containers"].get("adp", [])),
    "html-in-description": lambda r: bool(HTML_RE.search(_description(r))),
    "rejected": lambda r: r["cveMetadata"]["state"] == "REJECTED",
    "long-description": lambda r: len(_description(r)) >= LONG_DESCRIPTION,
    "sql-injection-in-description": lambda r: "sql injection" in _description(r).lower(),
    "exploit-reference": lambda r: any(
        "exploit" in (ref.get("tags") or []) for ref in _cna(r).get("references", [])
    ),
}


@pytest.mark.parametrize(
    ("cve_id", "feature"),
    [(cid, f) for cid, e in sorted(MANIFEST["records"].items()) for f in e["features"]],
)
def test_feature_claim_is_true(cve_id, feature):
    if feature == "kev":
        assert cve_id in KEV_IDS, f"{cve_id} is not in the KEV fixture"
        return
    if feature.startswith("cwe:"):
        assert _cwe_ids(RECORDS[cve_id]) == {feature.split(":", 1)[1]}
        return
    if feature.startswith("vendor:"):
        vendors = {(a.get("vendor") or "") for a in _cna(RECORDS[cve_id]).get("affected", [])}
        assert feature.split(":", 1)[1] in vendors
        return
    assert feature in CHECKS, f"unknown feature tag {feature}"
    assert CHECKS[feature](RECORDS[cve_id]), f"{cve_id} does not have {feature}"
