"""CWE -> simulation engine (DESIGN 6 step 4, 8.2, 16.6, 16.8).

Order: the record's `cwe` list (CNA first, else ADP: chosen in normalize) -> `"cwe"`; else the
nearest CWE parent (view 1000 `ChildOf`) that is in the map -> `"cwe-parent"`; else clear
keywords in the description -> `"inferred"`; else no engine. A CWE match always wins.

`engines/cwe-map.json` is hand-maintained by the engines track; this module only reads it
(DESIGN 15.6). Inference rules are in `engine_keywords.yaml`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CWE_MAP_PATH = REPO_ROOT / "engines" / "cwe-map.json"
KEYWORDS_PATH = Path(__file__).resolve().parent / "engine_keywords.yaml"

_ENGINE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
_KEYWORD_RE = re.compile(r"^[a-z0-9]+([ -][a-z0-9]+)*$")
_PHRASE_RE = re.compile(r"^[a-z0-9]+( [a-z0-9]+)*$")
# A match must not touch a word character, "-", "/", or a "." that joins a word ("xss.js").
_BEFORE = r"(?<![A-Za-z0-9_\-/.])"
_AFTER = r"(?![A-Za-z0-9_\-/]|\.[A-Za-z0-9])"
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")


# --- the map ------------------------------------------------------------------

def load_cwe_map(path: Path = CWE_MAP_PATH) -> dict[str, str]:
    """{CWE ID: engine}; any problem with the file is a ValueError."""
    name = Path(path).name
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{name}: expected a JSON object")
    unknown = set(data) - {"about", "engines"}
    if unknown:
        raise ValueError(f"{name}: unknown key {sorted(unknown)[0]!r}")
    engines = data.get("engines")
    if not isinstance(engines, dict) or not engines:
        raise ValueError(f"{name}: engines must be an object of engine name -> CWE IDs")
    out: dict[str, str] = {}
    for engine, cwes in engines.items():
        if not isinstance(engine, str) or not _ENGINE_RE.match(engine):
            raise ValueError(f"{name}: bad engine name {engine!r}")
        if not isinstance(cwes, list) or not cwes:
            raise ValueError(f"{name}: {engine}: expected a non-empty list of CWE IDs")
        for cwe in cwes:
            if not isinstance(cwe, str) or not _CWE_RE.match(cwe):
                raise ValueError(f"{name}: {engine}: bad CWE ID {cwe!r}")
            if cwe in out:
                raise ValueError(f"{name}: {cwe} is listed for more than one engine "
                                 f"({out[cwe]}, {engine})")
            out[cwe] = engine
    return out


@lru_cache(maxsize=1)
def default_cwe_map() -> dict[str, str]:
    return load_cwe_map()


def engine_from_cwes(
    cwes: Sequence[str], cwe_map: Mapping[str, str], parents: Mapping[str, Sequence[str]],
) -> tuple[str, str] | None:
    """(engine, "cwe" | "cwe-parent") from the record's CWEs, or None.

    The first CWE that is in the map wins. Otherwise each CWE in turn is walked up its parents,
    level by level; the nearest level with a mapped ancestor decides, and if that level names
    two different engines, the CWE is ambiguous and the next CWE is tried.
    """
    for cwe in cwes:
        if cwe in cwe_map:
            return cwe_map[cwe], "cwe"
    for cwe in cwes:
        seen = {cwe}
        level = [p for p in parents.get(cwe, ()) if p not in seen]
        while level:
            found = {cwe_map[p] for p in level if p in cwe_map}
            if len(found) == 1:
                return found.pop(), "cwe-parent"
            if found:
                break  # ambiguous at this distance
            seen.update(level)
            level = [g for p in level for g in parents.get(p, ()) if g not in seen]
    return None


# --- inference -------------------------------------------------------------------

@dataclass(frozen=True)
class KeywordRules:
    infer: dict[str, tuple[re.Pattern[str], ...]]
    detect_only: dict[str, tuple[re.Pattern[str], ...]]
    block_phrases: tuple[str, ...]
    not_with: dict[str, tuple[re.Pattern[str], ...]]


def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    body = r"[\s-]+".join(re.escape(w) for w in re.split(r"[ -]", keyword))
    return re.compile(f"{_BEFORE}{body}s?{_AFTER}", re.IGNORECASE)


def _classes(name: str, section: str, value: object) -> dict[str, tuple[re.Pattern[str], ...]]:
    if not isinstance(value, dict):
        raise ValueError(f"{name}: {section} must be a mapping of class -> keywords")
    out = {}
    for cls, keywords in value.items():
        if not isinstance(cls, str) or not _ENGINE_RE.match(cls):
            raise ValueError(f"{name}: {section}: bad class name {cls!r}")
        if not isinstance(keywords, list) or not keywords:
            raise ValueError(f"{name}: {section} {cls}: expected a non-empty list of keywords")
        for k in keywords:
            if not isinstance(k, str) or not _KEYWORD_RE.match(k):
                raise ValueError(f"{name}: {section} {cls}: bad keyword {k!r} "
                                 "(lowercase words joined by space or hyphen)")
        out[cls] = tuple(_keyword_pattern(k) for k in keywords)
    return out


def load_keyword_rules(path: Path = KEYWORDS_PATH) -> KeywordRules:
    """Read and check engine_keywords.yaml; any problem is a ValueError."""
    name = Path(path).name
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{name}: expected a mapping")
    unknown = set(data) - {"infer", "detect_only", "block_phrases", "not_with"}
    if unknown:
        raise ValueError(f"{name}: unknown section {sorted(unknown)[0]!r}")
    infer = _classes(name, "infer", data.get("infer"))
    detect = _classes(name, "detect_only", data.get("detect_only"))
    if set(infer) & set(detect):
        raise ValueError(f"{name}: class in both infer and detect_only: "
                         f"{sorted(set(infer) & set(detect))[0]}")
    phrases = data.get("block_phrases")
    if not isinstance(phrases, list) or not phrases or not all(
        isinstance(p, str) and _PHRASE_RE.match(p) for p in phrases
    ):
        raise ValueError(f"{name}: block_phrases must be a non-empty list of lowercase phrases")
    not_with = _classes(name, "not_with", data.get("not_with", {})) if data.get("not_with") else {}
    if set(not_with) - set(infer):
        raise ValueError(f"{name}: not_with names a class that is not under infer: "
                         f"{sorted(set(not_with) - set(infer))[0]}")
    return KeywordRules(infer=infer, detect_only=detect, block_phrases=tuple(phrases),
                        not_with=not_with)


@lru_cache(maxsize=1)
def default_keyword_rules() -> KeywordRules:
    return load_keyword_rules()


def _without_products(text: str, products: Iterable[str]) -> str:
    for product in sorted({p for p in products if p and p.strip()}, key=len, reverse=True):
        text = re.sub(f"{_BEFORE}{re.escape(product)}{_AFTER}", " ", text, flags=re.IGNORECASE)
    return text


def infer_engine(
    description: str, products: Iterable[str] = (), rules: KeywordRules | None = None,
) -> str | None:
    """The one inferable class the description names clearly, or None (DESIGN 16.6)."""
    r = default_keyword_rules() if rules is None else rules
    text = _without_products(description or "", products)
    named: set[str] = set()
    for sentence in _SENTENCE_RE.split(text):
        low = sentence.lower()
        if any(re.search(rf"\b{re.escape(p)}\b", low) for p in r.block_phrases):
            continue
        for cls, patterns in (*r.infer.items(), *r.detect_only.items()):
            if any(p.search(sentence) for p in patterns):
                named.add(cls)
    if len(named) != 1 or next(iter(named)) not in r.infer:
        return None
    cls = named.pop()
    if any(p.search(text) for p in r.not_with.get(cls, ())):
        return None  # e.g. XSS that is the consequence of an XML attack (XXE, XML injection)
    return cls


# --- the whole rule ------------------------------------------------------------------

def map_engine(
    record: Mapping, cwe_map: Mapping[str, str] | None = None,
    parents: Mapping[str, Sequence[str]] | None = None, rules: KeywordRules | None = None,
) -> tuple[str | None, str | None]:
    """(engine, engineSource) for a normalised record; (None, None) when nothing maps."""
    if record.get("state") != "PUBLISHED":
        return None, None
    m = default_cwe_map() if cwe_map is None else cwe_map
    found = engine_from_cwes(record.get("cwe") or [], m, parents or {})
    if found:
        return found
    products = [a.get("product") or "" for a in record.get("affected") or []]
    inferred = infer_engine(record.get("description", ""), products, rules)
    return (inferred, "inferred") if inferred else (None, None)
