"""Rebuild the KEV, EPSS and CWE fixtures from real downloads.

    python pipeline/tests/fixtures/feeds/make_fixtures.py KEV.json EPSS.csv.gz CWEC.xml.zip

Inputs are the real files from the URLs in pipeline/sources/{kev,epss,cwe}.py. Kept entries are
copied unchanged; only the selection is ours:
- kev.json: catalog fields + the entries for the fixture CVEs (and CVE-2021-44228).
  `count` is set to the number of entries kept, so the count check still applies.
- epss.csv.gz: the two header lines + rows for the fixture CVEs present in EPSS + CVE-1999-0001.
- cwec.xml.zip: the catalog header + the fixture CVEs' CWEs and all their view-1000 ancestors,
  one deprecated weakness (CWE-1187), one grouping (CWE-264) and view 1000. MITRE's copyright
  designation and licence are added as an XML comment and as CWE-NOTICE.txt (CWE Terms of Use).
"""

from __future__ import annotations

import gzip
import io
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CVES = HERE.parent / "cves"
STAMP = (2026, 12, 23, 0, 0, 0)
# The CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html, read 2026-12-24) require
# every copy to reproduce MITRE's copyright designation and the licence. Both are verbatim.
CWE_NOTICE = (
    "Copyright © 2006–2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are "
    "trademarks of The MITRE Corporation.\n\n"
    "CWE™ is free to use by any organization or individual for any research, development, "
    "and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation "
    "hereby grants you a non-exclusive, royalty-free license to use CWE for research, "
    "development, and commercial purposes. Any copy you make for such purposes is authorized on "
    "the condition that you reproduce MITRE’s copyright designation and this license in any "
    "such copy.\n\n"
    "Source: https://cwe.mitre.org/about/termsofuse.html\n"
)
EXTRA_KEV = ["CVE-2021-44228"]
EXTRA_EPSS = ["CVE-1999-0001"]
EXTRA_WEAKNESSES = ["1187"]
GROUPINGS = ["264"]
VIEWS = ["1000"]


def fixture_records() -> dict[str, dict]:
    return {
        p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(CVES.glob("CVE-*.json"))
    }


def fixture_cwes(records: dict[str, dict]) -> set[str]:
    out = set()
    for r in records.values():
        for c in [r["containers"].get("cna", {}), *r["containers"].get("adp", [])]:
            for pt in c.get("problemTypes", []) or []:
                for d in pt.get("descriptions", []) or []:
                    cwe = d.get("cweId") or ""
                    if cwe.startswith("CWE-"):
                        out.add(cwe.removeprefix("CWE-"))
    return out


def kev(src: Path, wanted: list[str]) -> bytes:
    data = json.loads(src.read_text(encoding="utf-8"))
    kept = [v for v in data["vulnerabilities"] if v["cveID"] in wanted]
    data["vulnerabilities"] = sorted(kept, key=lambda v: v["cveID"])
    data["count"] = len(kept)
    return (json.dumps(data, indent=2) + "\n").encode("utf-8")


def epss(src: Path, wanted: set[str]) -> bytes:
    with gzip.open(src, "rt", encoding="utf-8", newline="") as f:
        lines = f.read().splitlines(keepends=True)
    kept = lines[:2] + [ln for ln in lines[2:] if ln.split(",", 1)[0] in wanted]
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
        g.write("".join(kept).encode("utf-8"))
    return buf.getvalue()


def block(xml: str, tag: str, cwe_id: str) -> str:
    m = re.search(rf'[ \t]*<{tag} ID="{cwe_id}".*?</{tag}>\n', xml, re.S)
    if not m:
        raise SystemExit(f"{tag} {cwe_id} not found")
    return m.group(0)


def view1000_parents(weakness: str) -> list[str]:
    return re.findall(r'Nature="ChildOf" CWE_ID="(\d+)" View_ID="1000"', weakness)


def cwe(src: Path, start: set[str]) -> tuple[str, bytes]:
    with zipfile.ZipFile(src) as z:
        (name,) = z.namelist()
        xml = z.read(name).decode("utf-8")
    seen, todo = set(), sorted(start)
    while todo:
        cid = todo.pop()
        if cid in seen:
            continue
        seen.add(cid)
        todo.extend(view1000_parents(block(xml, "Weakness", cid)))
    header = xml[: xml.index("<Weaknesses>")]
    decl_end = header.index("?>") + 2
    assert "--" not in CWE_NOTICE  # not allowed inside an XML comment
    header = f"{header[:decl_end]}\n<!--\n{CWE_NOTICE}-->{header[decl_end:]}"
    weaknesses = "".join(
        block(xml, "Weakness", c) for c in sorted(seen | set(EXTRA_WEAKNESSES), key=int)
    )
    groupings = "".join(block(xml, "Grouping", c) for c in GROUPINGS)
    views = "".join(block(xml, "View", c) for c in VIEWS)
    out = (
        f"{header}<Weaknesses>\n{weaknesses}\t</Weaknesses>\n"
        f"\t<Groupings>\n{groupings}\t</Groupings>\n"
        f"\t<Views>\n{views}\t</Views>\n</Weakness_Catalog>\n"
    )
    buf = io.BytesIO()
    info = zipfile.ZipInfo(name, STAMP)
    info.compress_type = zipfile.ZIP_DEFLATED  # a ZipInfo ignores the ZipFile's default
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(info, out.encode("utf-8"), compresslevel=9)
    return name, buf.getvalue()


def main(argv: list[str]) -> None:
    kev_src, epss_src, cwe_src = map(Path, argv)
    records = fixture_records()
    files = {
        "kev.json": kev(kev_src, sorted(records) + EXTRA_KEV),
        "epss.csv.gz": epss(epss_src, set(records) | set(EXTRA_EPSS)),
    }
    xml_name, files["cwec.xml.zip"] = cwe(cwe_src, fixture_cwes(records))
    files["CWE-NOTICE.txt"] = (
        "Notice for cwec.xml.zip (an extract of the MITRE CWE List).\n\n" + CWE_NOTICE
    ).encode("utf-8")
    for name, data in files.items():
        (HERE / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")
    print(f"(CWE member: {xml_name})")


if __name__ == "__main__":
    main(sys.argv[1:])
