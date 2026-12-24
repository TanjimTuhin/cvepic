"""MITRE CWE parser: names, kinds and view-1000 parents; unsafe or bad input is a clear error."""

import io
import zipfile
from pathlib import Path

import pytest

from pipeline.sources.cwe import CWE_URL, parse_cwe
from pipeline.sources.feed import FeedError

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "feeds" / "cwec.xml.zip"
NS = "http://cwe.mitre.org/cwe-8"


def zipped(tmp_path, members: dict[str, bytes]) -> Path:
    p = tmp_path / "cwec.xml.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    p.write_bytes(buf.getvalue())
    return p


def catalog(body: str, root: str = "Weakness_Catalog") -> bytes:
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<{root} Name="CWE" Version="9.9" xmlns="{NS}">{body}</{root}>'
    ).encode()


ONE = '<Weaknesses><Weakness ID="1" Name="One" Status="Stable"/></Weaknesses>'


@pytest.fixture(scope="module")
def feed():
    return parse_cwe(FIXTURE)


def test_url_is_the_official_https_file():
    assert CWE_URL == "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"


def test_version_and_name(feed):
    assert feed.name == "CWE"
    assert feed.version == "5.1"


def test_weakness_entry(feed):
    assert feed.records["CWE-89"] == {
        "name": "Improper Neutralization of Special Elements used in an SQL Command",
        "kind": "weakness",
        "status": "Stable",
        "usage": "Allowed",
        "parents": ["CWE-943"],  # view 1000 only; the view-1003 parent CWE-74 is not used
    }


def test_parent_chain_reaches_a_pillar(feed):
    chain, cur = [], "CWE-89"
    while feed.records[cur]["parents"]:
        cur = feed.records[cur]["parents"][0]
        chain.append(cur)
    assert chain == ["CWE-943", "CWE-74", "CWE-707"]
    assert feed.records["CWE-707"]["parents"] == []


def test_every_parent_is_in_the_fixture(feed):
    for cwe_id, entry in feed.records.items():
        for parent in entry["parents"]:
            assert parent in feed.records, f"{cwe_id} -> {parent}"


def test_deprecated_weakness_is_kept_and_marked(feed):
    entry = feed.records["CWE-1187"]
    assert entry["status"] == "Deprecated" and entry["kind"] == "weakness"


def test_grouping_and_view_are_kept_and_marked(feed):
    assert feed.records["CWE-264"]["kind"] == "grouping"
    assert feed.records["CWE-264"]["name"] == "Permissions, Privileges, and Access Controls"
    assert feed.records["CWE-1000"]["kind"] == "view"
    assert feed.records["CWE-264"]["parents"] == []


def test_all_fixture_record_cwes_are_present(feed):
    for cwe_id in ("CWE-22", "CWE-79", "CWE-89", "CWE-284", "CWE-416", "CWE-601"):
        assert feed.records[cwe_id]["kind"] == "weakness"


def test_minimal_catalog_without_usage(tmp_path):
    feed = parse_cwe(zipped(tmp_path, {"cwec_v9.9.xml": catalog(ONE)}))
    assert feed.records == {
        "CWE-1": {"name": "One", "kind": "weakness", "status": "Stable", "usage": None,
                  "parents": []},
    }


def test_older_catalogs_with_categories_are_read(tmp_path):
    body = ONE + '<Categories><Category ID="2" Name="Two" Status="Draft"/></Categories>'
    feed = parse_cwe(zipped(tmp_path, {"c.xml": catalog(body)}))
    assert feed.records["CWE-2"]["kind"] == "category"


@pytest.mark.parametrize(("members", "message"), [
    ({}, "expected one XML file"),
    ({"a.xml": catalog(ONE), "b.xml": catalog(ONE)}, "expected one XML file"),
    ({"readme.txt": b"hi"}, "expected one XML file"),
    ({"c.xml": b"<Weakness_Catalog"}, "not valid XML"),
    ({"c.xml": b"\xff\xfe\x00junk"}, "not valid XML"),
    ({"c.xml": catalog(ONE, root="Something_Else")}, "unexpected root"),
    ({"c.xml": catalog("<Weaknesses/>")}, "no weaknesses"),
    ({"c.xml": catalog('<Weaknesses><Weakness ID="x1" Name="Bad"/></Weaknesses>')}, "bad CWE ID"),
    ({"c.xml": catalog(ONE + ONE.replace("Weaknesses>", "Groupings>")
                       .replace("Weakness ", "Grouping "))}, "duplicate CWE-1"),
])
def test_bad_input_is_a_clear_error(tmp_path, members, message):
    with pytest.raises(FeedError, match=f"^CWE: .*{message}"):
        parse_cwe(zipped(tmp_path, members))


@pytest.mark.parametrize("prolog", [
    '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>',
    '<!DOCTYPE x SYSTEM "file:///etc/passwd">',
    '<!ENTITY a "x">',
])
def test_doctype_and_entities_are_refused(tmp_path, prolog):
    xml = catalog(ONE).replace(b"?>\n", f"?>\n{prolog}\n".encode(), 1)
    with pytest.raises(FeedError, match="^CWE: .*DOCTYPE or ENTITY"):
        parse_cwe(zipped(tmp_path, {"c.xml": xml}))


@pytest.mark.parametrize(("encoding", "message"), [
    ("utf-16", "DOCTYPE or ENTITY"),  # expat reads it, sees the DOCTYPE, refuses
    ("utf-16-be", "not valid XML"),  # no byte-order mark: expat cannot read it at all
    ("utf-32", "not valid XML"),  # an encoding expat does not support
])
def test_doctype_in_another_encoding_is_refused(tmp_path, encoding, message):
    """A byte scan cannot see `<!DOCTYPE` in UTF-16/32; the file must still never be parsed."""
    xml = (
        f'<?xml version="1.0" encoding="{encoding.upper()}"?>\n'
        '<!DOCTYPE x [<!ENTITY e "INJECTED">]>\n'
        f'<Weakness_Catalog Version="1" xmlns="{NS}"><Weaknesses>'
        '<Weakness ID="1" Name="&e;" Status="Stable"/></Weaknesses></Weakness_Catalog>'
    ).encode(encoding)
    with pytest.raises(FeedError, match=f"^CWE: .*{message}"):
        parse_cwe(zipped(tmp_path, {"c.xml": xml}))


def test_utf16_without_doctype_is_fine(tmp_path):
    xml = catalog(ONE).decode().replace('encoding="UTF-8"', 'encoding="UTF-16"').encode("utf-16")
    assert parse_cwe(zipped(tmp_path, {"c.xml": xml})).records["CWE-1"]["name"] == "One"


@pytest.mark.parametrize("version", ["5.1&lt;b&gt;", "&lt;script&gt;", "", "v5", "5..1"])
def test_bad_catalog_version_is_a_clear_error(tmp_path, version):
    xml = catalog(ONE).replace(b'Version="9.9"', f'Version="{version}"'.encode())
    with pytest.raises(FeedError, match="^CWE: .*bad catalog version"):
        parse_cwe(zipped(tmp_path, {"c.xml": xml}))


def test_fixture_carries_mitres_copyright_and_licence():
    """CWE Terms of Use: every copy must reproduce MITRE's copyright designation and licence."""
    with zipfile.ZipFile(FIXTURE) as z:
        xml = z.read(z.namelist()[0]).decode("utf-8")
    notice = (FIXTURE.parent / "CWE-NOTICE.txt").read_text(encoding="utf-8")
    for text in (xml, notice):
        assert "Copyright © 2006–2026, The MITRE Corporation." in text
        assert "reproduce MITRE’s copyright designation and this license in any such copy" in text


def test_not_a_zip_is_a_clear_error(tmp_path):
    p = tmp_path / "cwec.xml.zip"
    p.write_bytes(b"<html>maintenance</html>")
    with pytest.raises(FeedError, match="^CWE: .*not a valid zip"):
        parse_cwe(p)


def test_corrupt_zip_is_a_clear_error(tmp_path):
    p = tmp_path / "cwec.xml.zip"
    data = bytearray(FIXTURE.read_bytes())
    data[200] ^= 0xFF
    p.write_bytes(bytes(data))
    with pytest.raises(FeedError, match="^CWE: .*not a valid zip"):
        parse_cwe(p)


def test_oversized_xml_is_refused(tmp_path, monkeypatch):
    import pipeline.sources.cwe as cwe

    monkeypatch.setattr(cwe, "MAX_XML_BYTES", 100)
    with pytest.raises(FeedError, match="^CWE: .*larger than 100 bytes"):
        parse_cwe(zipped(tmp_path, {"c.xml": catalog(ONE)}))


def test_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(FeedError, match="^CWE: "):
        parse_cwe(tmp_path / "nope.zip")
