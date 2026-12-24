"""Reference links: stored as https:// only (http:// is rewritten to https://, then duplicates are
removed), never exploit-tagged, never to an exploit/PoC site (DESIGN §6, §16.4).

A host is denied when it equals a denylist entry or is a subdomain of one (label boundary), so
`www.exploit-db.com` is denied but `notexploit-db.com` and `exploit-db.com.example.org` are not.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

DENYLIST_PATH = Path(__file__).resolve().parent / "exploit_hosts.txt"
EXPLOIT_TAGS = frozenset({"exploit", "x_refsource_exploit-db"})  # compared lowercased
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")
# Never allowed in a reference: whitespace, control characters, or characters that could break
# out of an HTML attribute if the URL were ever placed in one carelessly.
_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f<>\"'`\\]")


def load_denylist(path: Path = DENYLIST_PATH) -> frozenset[str]:
    hosts: list[str] = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        host = line.split("#", 1)[0].strip()
        if not host:
            continue
        if host != host.lower():
            raise ValueError(f"{Path(path).name} line {n}: host must be lowercase: {host!r}")
        if not _HOST_RE.match(host):
            raise ValueError(f"{Path(path).name} line {n}: not a plain host name: {host!r}")
        if host in hosts:
            raise ValueError(f"{Path(path).name} line {n}: duplicate host {host!r}")
        hosts.append(host)
    return frozenset(hosts)


@lru_cache(maxsize=1)
def default_denylist() -> frozenset[str]:
    return load_denylist()


def is_denied(host: str, denylist: frozenset[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in denylist)


def _usable_url(url: object) -> str | None:
    """The URL with an https:// scheme, or None. http:// is rewritten to https:// (owner
    decision after T05); the scheme is matched case-insensitively. Other schemes are dropped."""
    if not isinstance(url, str):
        return None
    url = url.strip()
    scheme, sep, rest = url.partition("://")
    if not sep or scheme.lower() not in ("http", "https"):
        return None
    url = "https://" + rest
    if _BAD_URL_CHARS.search(url):
        return None
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return url if host and "." in host else None


def filter_references(refs: Iterable[object], denylist: frozenset[str] | None = None) -> list[str]:
    """The https URLs to show, in order, without duplicates, exploit tags or denied hosts."""
    deny = default_denylist() if denylist is None else denylist
    out: list[str] = []
    for ref in refs if isinstance(refs, list | tuple) else []:
        if not isinstance(ref, dict):
            continue
        url = _usable_url(ref.get("url"))
        if url is None or url in out:
            continue
        tags = ref.get("tags") if isinstance(ref.get("tags"), list) else []
        if any(isinstance(t, str) and t.lower() in EXPLOIT_TAGS for t in tags):
            continue
        if is_denied(urlsplit(url).hostname or "", deny):
            continue
        out.append(url)
    return out
