"""Reference filtering: http:// rewritten to https://, then de-duplicated; no exploit-tagged
links, no links to exploit/PoC sites."""

import json
from pathlib import Path

import pytest

from pipeline.references import (
    DENYLIST_PATH,
    filter_references,
    is_denied,
    load_denylist,
)

CVES = Path(__file__).resolve().parent / "fixtures" / "cves"
DENY = load_denylist()


def refs(*urls, tags=None):
    return [{"url": u, **({"tags": tags} if tags else {})} for u in urls]


# --- the denylist file ------------------------------------------------------

def test_denylist_is_the_owner_approved_start_list():
    assert DENY == frozenset({
        "exploit-db.com", "packetstormsecurity.com", "packetstorm.news", "0day.today",
        "cxsecurity.com", "vulnerability-lab.com", "seebug.org", "sploitus.com",
        "kitploit.com", "gist.github.com",
    })


def test_every_denylist_line_is_a_plain_lowercase_host_with_a_reason():
    for line in DENYLIST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        host, _, reason = line.partition("#")
        assert host.strip() == host.strip().lower(), line
        assert "/" not in host and ":" not in host, line
        assert reason.strip(), f"no reason given: {line}"


@pytest.mark.parametrize(("content", "message"), [
    ("Exploit-DB.com  # upper case\n", "lowercase"),
    ("https://exploit-db.com  # scheme\n", "host name"),
    ("exploit-db.com/exploits  # path\n", "host name"),
    ("localhost  # no dot\n", "host name"),
    ("a.com  # x\na.com  # y\n", "duplicate"),
])
def test_bad_denylist_files_are_rejected(tmp_path, content, message):
    p = tmp_path / "deny.txt"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_denylist(p)


# --- host matching ----------------------------------------------------------

@pytest.mark.parametrize("host", [
    "exploit-db.com", "www.exploit-db.com", "WWW.Exploit-DB.com", "www.exploit-db.com.",
    "packetstormsecurity.com", "dl.packetstormsecurity.com", "gist.github.com",
])
def test_denied_hosts(host):
    assert is_denied(host, DENY)


@pytest.mark.parametrize("host", [
    "notexploit-db.com",  # similar name, different site
    "exploit-db.com.example.org",  # denylisted name as a sub-label of another site
    "github.com",  # official GitHub security advisories live here
    "msrc.microsoft.com",
    "seclists.org",  # owner decision T05: not on the list (also official notices)
    "huntr.com",
    "hackerone.com",
])
def test_allowed_hosts(host):
    assert not is_denied(host, DENY)


# --- filter_references ------------------------------------------------------

def test_exploit_tagged_reference_is_dropped():
    assert filter_references(refs("https://vendor.example/advisory", tags=["exploit"])) == []


def test_legacy_exploit_db_tag_is_dropped():
    out = filter_references(refs("https://vendor.example/a", tags=["x_refsource_EXPLOIT-DB"]))
    assert out == []


def test_link_to_a_denylisted_host_is_dropped_even_without_a_tag():
    out = filter_references(refs("https://packetstormsecurity.com/files/164418/x.html"))
    assert out == []


def test_official_advisory_on_a_similar_looking_host_is_kept():
    urls = [
        "https://notexploit-db.com/advisory/1",
        "https://exploit-db.com.example.org/notice",
        "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38204",
        "https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6",
        "https://vendor.example/security/exploitation-guidance",  # "exploit" in the path only
    ]
    assert filter_references(refs(*urls, tags=["vendor-advisory"])) == urls


def test_userinfo_cannot_hide_a_denylisted_host():
    assert filter_references(refs("https://msrc.microsoft.com@www.exploit-db.com/x")) == []


@pytest.mark.parametrize(("url", "expected"), [
    ("http://vendor.example/advisory", "https://vendor.example/advisory"),
    ("HTTP://vendor.example/advisory", "https://vendor.example/advisory"),
    ("HTTPS://vendor.example/advisory", "https://vendor.example/advisory"),
    ("http://lists.apache.org/thread/abc?x=1#frag", "https://lists.apache.org/thread/abc?x=1#frag"),
    ("http://vendor.example:8080/a", "https://vendor.example:8080/a"),
])
def test_http_is_rewritten_to_https(url, expected):
    """Owner decision (after T05): http:// links are rewritten to https://, not dropped."""
    assert filter_references(refs(url)) == [expected]


def test_http_and_https_forms_of_one_link_become_one():
    out = filter_references(refs(
        "http://a.example/1", "https://a.example/1", "https://b.example/2", "HTTP://a.example/1",
    ))
    assert out == ["https://a.example/1", "https://b.example/2"]


def test_rewritten_http_link_to_a_denylisted_host_is_still_dropped():
    assert filter_references(refs("http://packetstormsecurity.com/files/1/x.html")) == []
    assert filter_references(refs("http://www.exploit-db.com/exploits/1")) == []


def test_rewritten_http_link_tagged_exploit_is_still_dropped():
    assert filter_references(refs("http://vendor.example/a", tags=["exploit"])) == []


@pytest.mark.parametrize("url", [
    "ftp://vendor.example/file",
    "httpx://vendor.example/file",
    "http//vendor.example/file",
    "http://",
    "javascript:alert(1)",
    "//vendor.example/x",
    "https://",
    "https:///path-only",
    "https://vendor.example/a b",
    "https://vendor.example/a\tb",
    'https://vendor.example/"onmouseover="x',
    "https://vendor.example/<script>",
    "",
])
def test_unusable_urls_are_dropped(url):
    assert filter_references(refs(url)) == []


@pytest.mark.parametrize("ref", [None, "https://x.example", {"url": None}, {"url": 42}, {}])
def test_malformed_reference_entries_are_skipped(ref):
    assert filter_references([ref, {"url": "https://ok.example/a"}]) == ["https://ok.example/a"]


def test_duplicates_are_removed_keeping_the_first():
    out = filter_references(refs("https://a.example/1", "https://b.example/2", "https://a.example/1"))
    assert out == ["https://a.example/1", "https://b.example/2"]


def test_surrounding_whitespace_is_trimmed():
    assert filter_references(refs("  https://a.example/1 ")) == ["https://a.example/1"]


# --- on the real fixture records -------------------------------------------

def fixture_refs(cve_id):
    r = json.loads((CVES / f"{cve_id}.json").read_text(encoding="utf-8"))
    return r["containers"]["cna"].get("references", [])


def test_real_exploit_db_link_in_cve_2019_5418_is_dropped():
    raw = [r["url"] for r in fixture_refs("CVE-2019-5418")]
    assert "https://www.exploit-db.com/exploits/46585/" in raw
    out = filter_references(fixture_refs("CVE-2019-5418"))
    assert not any("exploit-db" in u for u in out)


def test_real_packet_storm_links_in_the_fixtures_are_dropped():
    found = 0
    for p in CVES.glob("CVE-*.json"):
        r = json.loads(p.read_text(encoding="utf-8"))
        containers = [r["containers"].get("cna", {}), *r["containers"].get("adp", [])]
        all_refs = [ref for c in containers for ref in c.get("references", []) or []]
        found += sum("packetstormsecurity.com" in (ref.get("url") or "") for ref in all_refs)
        assert not any("packetstorm" in u for u in filter_references(all_refs)), p.stem
    assert found >= 10  # the fixtures really contain such links
