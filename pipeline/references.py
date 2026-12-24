"""Reference links: stored as https:// only (http:// is rewritten to https://, then duplicates are
removed), never exploit-tagged, never to an exploit/PoC site (DESIGN §6, §16.4).

A host is denied when it equals a denylist entry or is a subdomain of one (label boundary), so
`www.exploit-db.com` is denied but `notexploit-db.com` and `exploit-db.com.example.org` are not.

T05b: on hosts that also carry official notices, exploit-detail pages are dropped by URL path
(exploit_paths.yaml): huntr bounties, HackerOne reports, Full Disclosure, raw GitHub files and
every github.com link except advisories, commits, pulls, issues, releases and compares of a
repository whose name does not say poc/exploit. URL only: nothing here touches the network.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

DENYLIST_PATH = Path(__file__).resolve().parent / "exploit_hosts.txt"
PATH_RULES_PATH = Path(__file__).resolve().parent / "exploit_paths.yaml"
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


# --- T05b: exploit-detail paths ------------------------------------------------

_PREFIX_RE = re.compile(r"^/([a-z0-9._~-]+(/[a-z0-9._~-]+)*)?$")
_WORD_RE = re.compile(r"^[a-z0-9]+$")
_REPO_RE = re.compile(r"^[a-z0-9._-]+/[a-z0-9._-]+$")
_CAMEL_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+")


@dataclass(frozen=True)
class PathRules:
    drop_paths: dict[str, tuple[str, ...]]
    github_hosts: frozenset[str]
    github_keep_top: frozenset[str]
    github_keep_paths: tuple[tuple[str, ...], ...]
    poc_name_words: frozenset[str]
    drop_repos: frozenset[str]


def _str_list(value: object, what: str, pattern: re.Pattern[str]) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{what}: expected a non-empty list")
    for item in value:
        if not isinstance(item, str) or not pattern.match(item):
            raise ValueError(f"{what}: bad entry {item!r}")
    if len(set(value)) != len(value):
        raise ValueError(f"{what}: duplicate entry")
    return value


def load_path_rules(path: Path = PATH_RULES_PATH) -> PathRules:
    """Read and check exploit_paths.yaml; any problem is a ValueError."""
    name = Path(path).name
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{name}: expected a mapping")
    unknown = set(data) - {"drop_paths", "github"}
    if unknown:
        raise ValueError(f"{name}: unknown section {sorted(unknown)[0]!r}")
    drop = data.get("drop_paths")
    if not isinstance(drop, dict):
        raise ValueError(f"{name}: drop_paths must be a mapping of host -> list of paths")
    drop_paths: dict[str, tuple[str, ...]] = {}
    for host, prefixes in drop.items():
        if not isinstance(host, str) or not _HOST_RE.match(host):
            raise ValueError(f"{name}: drop_paths: not a lowercase host name: {host!r}")
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError(f"{name}: drop_paths {host}: expected a non-empty list of paths")
        for prefix in prefixes:
            if not isinstance(prefix, str) or not _PREFIX_RE.match(prefix):
                raise ValueError(f"{name}: drop_paths {host}: bad path {prefix!r} "
                                 "(lowercase, starting with /)")
        drop_paths[host] = tuple(prefixes)
    gh = data.get("github")
    if not isinstance(gh, dict) or set(gh) != {
        "hosts", "keep_top", "keep_paths", "poc_name_words", "drop_repos",
    }:
        raise ValueError(f"{name}: github needs exactly hosts, keep_top, keep_paths, "
                         "poc_name_words, drop_repos")
    keep_path_re = re.compile(r"^[a-z0-9-]+(/[a-z0-9-]+)*$")
    return PathRules(
        drop_paths=drop_paths,
        github_hosts=frozenset(_str_list(gh["hosts"], f"{name}: github hosts", _HOST_RE)),
        github_keep_top=frozenset(_str_list(gh["keep_top"], f"{name}: github keep_top", _WORD_RE)),
        github_keep_paths=tuple(
            tuple(p.split("/"))
            for p in _str_list(gh["keep_paths"], f"{name}: github keep_paths", keep_path_re)
        ),
        poc_name_words=frozenset(
            _str_list(gh["poc_name_words"], f"{name}: github poc_name_words", _WORD_RE)
        ),
        drop_repos=frozenset(_str_list(gh["drop_repos"], f"{name}: github drop_repos", _REPO_RE)),
    )


@lru_cache(maxsize=1)
def default_path_rules() -> PathRules:
    return load_path_rules()


def _segments(path: str) -> list[str]:
    """Path segments as a browser would request them: percent-decoded, "." and ".." resolved."""
    out: list[str] = []
    for seg in unquote(path).split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return out


def _host_matches(host: str, entry: str) -> bool:
    return host == entry or host.endswith("." + entry)


def name_words(name: str) -> set[str]:
    """Words of a repository name: split on non-alphanumerics and camelCase ("VulnPoC")."""
    words: set[str] = set()
    for chunk in re.split(r"[^A-Za-z0-9]+", re.sub(r"PoCs?", r" \g<0> ", name)):
        if chunk:
            words.add(chunk.lower())
            words.update(w.lower() for w in _CAMEL_RE.findall(chunk))
    return words


def exploit_detail_rule(url: str, rules: PathRules | None = None) -> str | None:
    """The name of the T05b rule that drops this https URL, or None if it is kept."""
    r = default_path_rules() if rules is None else rules
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    segs = _segments(parts.path)
    low = [s.lower() for s in segs]
    for entry, prefixes in r.drop_paths.items():
        if _host_matches(host, entry):
            for prefix in prefixes:
                want = [s for s in prefix.split("/") if s]
                if low[:len(want)] == want:
                    return f"path:{entry}"
    if host not in r.github_hosts:
        return None
    if low[:1] and low[0] in r.github_keep_top:
        return None
    if len(segs) < 3:
        return "github:path-type"  # github.com itself, an owner page or a repository root
    if f"{low[0]}/{low[1]}" in r.drop_repos:
        return "github:named-repo"
    if name_words(segs[1]) & r.poc_name_words:
        return "github:poc-name"
    if any(tuple(low[2:2 + len(keep)]) == keep for keep in r.github_keep_paths):
        return None
    return "github:path-type"


def filter_references(refs: Iterable[object], denylist: frozenset[str] | None = None) -> list[str]:
    """The https URLs to show, in order, without duplicates, exploit tags, denied hosts or
    exploit-detail paths (T05b)."""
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
        if exploit_detail_rule(url) is not None:
            continue
        out.append(url)
    return out
