"""FIRST EPSS parser: real fixture values, and every bad input is a clear error."""

import gzip
import json
from pathlib import Path

import jsonschema
import pytest

from pipeline.sources.epss import EPSS_URL, parse_epss
from pipeline.sources.feed import FeedError

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "feeds" / "epss.csv.gz"
SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schema" / "cve.schema.json").read_text(encoding="utf-8")
)
META = "#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z\n"
HEADER = "cve,epss,percentile\n"
ROW = "CVE-2024-6670,0.93,0.99835\n"


def write(tmp_path, text: str) -> Path:
    p = tmp_path / "epss.csv.gz"
    p.write_bytes(gzip.compress(text.encode("utf-8")))
    return p


def test_url_is_the_official_https_feed():
    assert EPSS_URL == "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def test_fixture_parses_to_records_keyed_by_cve_id():
    feed = parse_epss(FIXTURE)
    assert feed.name == "EPSS"
    assert feed.version == "2026-12-23"
    assert len(feed.records) == 13
    assert feed.records["CVE-2024-6670"] == {"score": 0.93, "percentile": 0.99835}
    assert "CVE-2000-1248" not in feed.records  # the REJECTED fixture has no score


def test_every_record_fits_the_schema_epss_object():
    validator = jsonschema.Draft202012Validator({"$defs": SCHEMA["$defs"], "$ref": "#/$defs/epss"})
    for cve_id, epss in parse_epss(FIXTURE).records.items():
        assert not list(validator.iter_errors(epss)), cve_id


def test_metadata_line_is_optional(tmp_path):
    feed = parse_epss(write(tmp_path, HEADER + ROW))
    assert feed.version is None and feed.records["CVE-2024-6670"]["score"] == 0.93


def test_windows_line_endings_are_fine(tmp_path):
    feed = parse_epss(write(tmp_path, (META + HEADER + ROW).replace("\n", "\r\n")))
    assert len(feed.records) == 1


@pytest.mark.parametrize(("text", "message"), [
    ("", "no header"),
    (META, "no header"),
    (META + "cve,score\n" + ROW, "unexpected header"),
    (META + HEADER, "no rows"),
    (META + HEADER + "CVE-2024-6670,0.93\n", "line 3: expected 3 fields"),
    (META + HEADER + ROW + "CVE-2024-1,0.1,0.2\n", "line 4: bad CVE ID"),
    (META + HEADER + "CVE-2024-6670,high,0.9\n", "line 3: bad number"),
    (META + HEADER + "CVE-2024-6670,1.5,0.9\n", "line 3: .*outside 0..1"),
    (META + HEADER + "CVE-2024-6670,0.5,-0.1\n", "line 3: .*outside 0..1"),
    (META + HEADER + "CVE-2024-6670,nan,0.5\n", "line 3: .*outside 0..1"),
    (META + HEADER + ROW + ROW, "line 4: duplicate CVE-2024-6670"),
])
def test_bad_input_is_a_clear_error(tmp_path, text, message):
    with pytest.raises(FeedError, match=f"^EPSS: .*{message}"):
        parse_epss(write(tmp_path, text))


@pytest.mark.parametrize("meta", [
    "#model_version:v1,score_date:<script>alert(1)</script>\n",
    "#model_version:v1,score_date:2026-13-45T00:00:00Z\n",
    "#model_version:v1,score_date:yesterday\n",
])
def test_bad_score_date_is_a_clear_error(tmp_path, meta):
    with pytest.raises(FeedError, match="^EPSS: line 1: bad score_date"):
        parse_epss(write(tmp_path, meta + HEADER + ROW))


def test_unzipped_size_is_capped(tmp_path, monkeypatch):
    import pipeline.sources.epss as epss

    monkeypatch.setattr(epss, "MAX_CSV_BYTES", 50)
    with pytest.raises(FeedError, match="^EPSS: .*larger than 50 bytes"):
        parse_epss(write(tmp_path, META + HEADER + ROW))


def test_not_gzip_is_a_clear_error(tmp_path):
    p = tmp_path / "epss.csv.gz"
    p.write_text(HEADER + ROW, encoding="utf-8")
    with pytest.raises(FeedError, match="^EPSS: .*not a valid gzip"):
        parse_epss(p)


def test_truncated_gzip_is_a_clear_error(tmp_path):
    p = tmp_path / "epss.csv.gz"
    p.write_bytes(FIXTURE.read_bytes()[:-20])
    with pytest.raises(FeedError, match="^EPSS: .*not a valid gzip"):
        parse_epss(p)


def test_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(FeedError, match="^EPSS: "):
        parse_epss(tmp_path / "nope.csv.gz")
