"""CISA KEV parser: real fixture values, and every bad input is a clear error."""

import json
from pathlib import Path

import jsonschema
import pytest

from pipeline.sources.feed import FeedError
from pipeline.sources.kev import KEV_URL, parse_kev

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "feeds" / "kev.json"
SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schema" / "cve.schema.json").read_text(encoding="utf-8")
)


def write(tmp_path, data) -> Path:
    p = tmp_path / "kev.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def good() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_url_is_the_official_https_feed():
    assert KEV_URL == (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )


def test_fixture_parses_to_records_keyed_by_cve_id():
    feed = parse_kev(FIXTURE)
    assert feed.name == "KEV"
    assert feed.version == "2026.12.23"
    assert len(feed.records) == 7
    assert feed.records["CVE-2021-41773"] == {"added": "2021-11-03", "due": "2021-11-17"}
    assert "CVE-2022-38476" not in feed.records


def test_every_record_fits_the_schema_kev_object():
    validator = jsonschema.Draft202012Validator({"$defs": SCHEMA["$defs"], "$ref": "#/$defs/kev"})
    for cve_id, kev in parse_kev(FIXTURE).records.items():
        assert not list(validator.iter_errors(kev)), cve_id


@pytest.mark.parametrize(("mangle", "message"), [
    (lambda d: "{not json", "not valid JSON"),
    (lambda d: "", "not valid JSON"),
    (lambda d: [1, 2], "not a JSON object"),
    (lambda d: {**d, "vulnerabilities": "x"}, "no vulnerabilities list"),
    (lambda d: {k: v for k, v in d.items() if k != "vulnerabilities"}, "no vulnerabilities list"),
    (lambda d: {**d, "vulnerabilities": [], "count": 0}, "no entries"),
    (lambda d: {**d, "count": 99}, "count 99 but 7 entries"),
    (lambda d: {**d, "vulnerabilities": [*d["vulnerabilities"], "x"], "count": 8}, "entry 8"),
    (lambda d: {**d, "vulnerabilities": [{**d["vulnerabilities"][0], "cveID": "CVE-19-1"},
                                         *d["vulnerabilities"][1:]]}, "bad CVE ID"),
    (lambda d: {**d, "vulnerabilities": [{**d["vulnerabilities"][0], "dateAdded": "07/07/2025"},
                                         *d["vulnerabilities"][1:]]}, "bad dateAdded"),
    (lambda d: {**d, "vulnerabilities": [{**d["vulnerabilities"][0], "dueDate": "2025-02-30"},
                                         *d["vulnerabilities"][1:]]}, "bad dueDate"),
    (lambda d: {**d, "vulnerabilities": [d["vulnerabilities"][0], *d["vulnerabilities"][:-1]]},
     "duplicate CVE-2019-5418"),
])
def test_bad_input_is_a_clear_error(tmp_path, mangle, message):
    with pytest.raises(FeedError, match=f"^KEV: .*{message}"):
        parse_kev(write(tmp_path, mangle(good())))


@pytest.mark.parametrize("version", ["<script>alert(1)</script>", "2026.13.45", 2026, "", None])
def test_bad_catalog_version_is_a_clear_error(tmp_path, version):
    with pytest.raises(FeedError, match="^KEV: bad catalogVersion"):
        parse_kev(write(tmp_path, {**good(), "catalogVersion": version}))


def test_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(FeedError, match="^KEV: "):
        parse_kev(tmp_path / "nope.json")
