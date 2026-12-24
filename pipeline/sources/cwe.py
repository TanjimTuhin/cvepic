"""MITRE CWE list (zipped XML) -> {CWE ID: {"name", "kind", "status", "usage", "parents"}}.

`parents` are the weakness's `ChildOf` relations in view 1000 (Research Concepts, the complete
hierarchy), the same relations the data spike used for coverage. `kind` is weakness, grouping
(called "category" before CWE 5.x), category or view. Deprecated entries are kept and marked by
`status`. `usage` is the Mapping_Notes usage (e.g. "Allowed", "Prohibited"), or None.

Security: the XML comes from the network, so a file with any DOCTYPE or ENTITY declaration, in
any encoding, is refused before the tree is built (no entity expansion, no external entities),
the XML size is capped, and the catalog version must look like "5.1".
"""

from __future__ import annotations

import re
import zipfile
import zlib
from pathlib import Path
from typing import TypedDict
from xml.etree import ElementTree as ET  # noqa: S405 - input is checked for DOCTYPE/ENTITY first
from xml.parsers import expat

from pipeline.sources.feed import Downloader, Feed, fail, fetch_feed

NAME = "CWE"
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
FILENAME = "cwec.xml.zip"
MAX_BYTES = 100_000_000  # download cap; the real zip is about 2 MB
MAX_XML_BYTES = 500_000_000  # unzipped cap; the real XML is about 17 MB
PARENT_VIEW = "1000"
SECTIONS = [
    ("Weaknesses", "Weakness", "weakness"),
    ("Groupings", "Grouping", "grouping"),
    ("Categories", "Category", "category"),
    ("Views", "View", "view"),
]
_UNSAFE_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_VERSION_RE = re.compile(r"^\d+(\.\d+)*$")


class CweEntry(TypedDict):
    name: str
    kind: str
    status: str | None
    usage: str | None
    parents: list[str]


def _read_xml(path: Path) -> bytes:
    try:
        with zipfile.ZipFile(path) as z:
            xml_members = [i for i in z.infolist() if i.filename.endswith(".xml")]
            if len(xml_members) != 1 or len(z.infolist()) != 1:
                raise fail(NAME, f"expected one XML file in the zip, found {len(z.infolist())} "
                                 f"member(s), {len(xml_members)} XML")
            info = xml_members[0]
            if info.file_size > MAX_XML_BYTES:
                raise fail(NAME, f"XML is larger than {MAX_XML_BYTES} bytes")
            with z.open(info) as f:
                data = f.read(MAX_XML_BYTES + 1)
    except FileNotFoundError as exc:
        raise fail(NAME, f"cannot read {Path(path).name}: {exc}") from exc
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError) as exc:
        raise fail(NAME, f"file is not a valid zip ({exc})") from exc
    if len(data) > MAX_XML_BYTES:
        raise fail(NAME, f"XML is larger than {MAX_XML_BYTES} bytes")
    return data


class _Unsafe(Exception):
    pass


def _refuse_dtd(data: bytes) -> None:
    """Refuse any DOCTYPE or entity declaration, whatever the file's encoding.

    A quick byte scan catches the usual UTF-8 case. The authoritative check is expat itself
    (the parser ElementTree uses), which decodes UTF-16/32 too and calls these handlers before
    any entity could be expanded.
    """
    if _UNSAFE_RE.search(data):
        raise fail(NAME, "XML contains a DOCTYPE or ENTITY declaration; refused")

    def refuse(*_args: object) -> None:
        raise _Unsafe

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    try:
        parser.Parse(data, True)
    except _Unsafe:
        raise fail(NAME, "XML contains a DOCTYPE or ENTITY declaration; refused") from None
    except (expat.ExpatError, ValueError) as exc:  # ValueError: encodings expat cannot read
        raise fail(NAME, f"file is not valid XML ({exc})") from exc


def parse_cwe(path: Path) -> Feed:
    data = _read_xml(Path(path))
    _refuse_dtd(data)
    try:
        root = ET.fromstring(data)  # noqa: S314 - DOCTYPE/ENTITY refused above
    except ET.ParseError as exc:
        raise fail(NAME, f"file is not valid XML ({exc})") from exc

    ns_uri, _, local = root.tag.rpartition("}")
    if local != "Weakness_Catalog":
        raise fail(NAME, f"unexpected root element {local!r}")
    ns = {"c": ns_uri.lstrip("{")} if ns_uri else {}
    q = "c:" if ns else ""

    records: dict[str, CweEntry] = {}
    for section, tag, kind in SECTIONS:
        for el in root.iterfind(f"{q}{section}/{q}{tag}", ns):
            raw_id = el.get("ID", "")
            if not raw_id.isdigit():
                raise fail(NAME, f"{tag} with bad CWE ID {raw_id!r}")
            cwe_id = f"CWE-{raw_id}"
            if cwe_id in records:
                raise fail(NAME, f"duplicate {cwe_id}")
            usage = el.find(f"{q}Mapping_Notes/{q}Usage", ns)
            parents = sorted(
                {
                    f"CWE-{rel.get('CWE_ID')}"
                    for rel in el.iterfind(f"{q}Related_Weaknesses/{q}Related_Weakness", ns)
                    if rel.get("Nature") == "ChildOf" and rel.get("View_ID") == PARENT_VIEW
                    and (rel.get("CWE_ID") or "").isdigit()
                },
                key=lambda c: int(c[4:]),
            )
            records[cwe_id] = {
                "name": el.get("Name") or "",
                "kind": kind,
                "status": el.get("Status"),
                "usage": usage.text.strip() if usage is not None and usage.text else None,
                "parents": parents,
            }
    if not any(r["kind"] == "weakness" for r in records.values()):
        raise fail(NAME, "catalog has no weaknesses")
    version = root.get("Version") or ""
    if not _VERSION_RE.match(version):
        raise fail(NAME, f"bad catalog version {version!r}")
    return Feed(name=NAME, version=version, records=records)


def fetch_cwe(cache_dir: Path, client: Downloader) -> Feed:
    return fetch_feed(
        client, name=NAME, url=CWE_URL, dest=Path(cache_dir) / FILENAME,
        max_bytes=MAX_BYTES, parse=parse_cwe,
    )
