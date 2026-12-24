"""Vendor and product names (owner decision after T05, replacing "no suffix stripping").

Rule (`vendor_name`): plain text, lowercase; remove ™ and ®; commas become spaces and dots are
removed; trailing legal suffixes (inc, llc, ltd, ...) are removed while more than one word is
left; spaces collapsed.
Match key (`vendor_key`): the rule's name, mapped through vendor_aliases.yaml, without spaces,
hyphens, dots or a leading "@". Spellings with one key are one vendor.
Display name (`VendorNames`): the most common original spelling in the group, over the whole data
set (ties: the alphabetically first), as plain text with its case kept.
vendor_aliases.yaml holds only what the rule cannot catch (renames), in rule form.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path

import yaml

from pipeline.clean import strip_html

ALIASES_PATH = Path(__file__).resolve().parent / "vendor_aliases.yaml"
LEGAL_SUFFIXES = frozenset({
    "inc", "llc", "ltd", "limited", "pvt", "corporation", "corp", "co", "gmbh", "ag", "se", "ab",
    "plc", "sa", "bv",
})
_KEY_DROP_RE = re.compile(r"[\s.\-]+")


def clean_name(name: object) -> str:
    """Plain text, lowercase, single spaces (used for products)."""
    return strip_html(name).lower() if isinstance(name, str) else ""


def original_spelling(name: object) -> str:
    """Plain text with single spaces, case kept: what a display name is chosen from."""
    return strip_html(name) if isinstance(name, str) else ""


def vendor_name(raw: object) -> str:
    text = clean_name(raw).replace("™", "").replace("®", "").replace(",", " ").replace(".", "")
    words = text.split()
    while len(words) > 1 and words[-1] in LEGAL_SUFFIXES:
        words.pop()
    return " ".join(words)


def _key(name: str) -> str:
    return _KEY_DROP_RE.sub("", name.removeprefix("@"))


def vendor_key(raw: object, aliases: Mapping[str, str] | None = None) -> str:
    table = default_aliases() if aliases is None else aliases
    key = _key(vendor_name(raw))
    return table.get(key, key)


def load_aliases(path: Path = ALIASES_PATH) -> dict[str, str]:
    """Return {alias key: canonical key}. The file is checked strictly; problems are ValueError."""
    name = Path(path).name
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{name}: expected a mapping of canonical name -> list of aliases")
    out: dict[str, str] = {}
    canonical_keys = set()
    for canonical, aliases in data.items():
        if not isinstance(canonical, str) or not canonical.strip():
            raise ValueError(f"{name}: empty or non-text canonical name {canonical!r}")
        if canonical != vendor_name(canonical):
            raise ValueError(f"{name}: canonical name not in rule form: {canonical!r}")
        if not isinstance(aliases, list):
            raise ValueError(f"{name}: aliases of {canonical!r} must be a list")
        target = _key(canonical)
        canonical_keys.add(target)
        for alias in aliases:
            if not isinstance(alias, str) or not alias or alias != vendor_name(alias):
                raise ValueError(f"{name}: alias not in rule form: {alias!r}")
            if alias == canonical:
                raise ValueError(f"{name}: {canonical!r} lists itself as an alias")
            key = _key(alias)
            if key == target:
                raise ValueError(f"{name}: the rule already merges {alias!r} into {canonical!r}")
            if key in out:
                raise ValueError(f"{name}: alias {alias!r} appears more than once")
            out[key] = target
    clash = sorted(set(out) & canonical_keys)
    if clash:
        raise ValueError(f"{name}: {clash[0]!r} is an alias and also a canonical name")
    return out


@lru_cache(maxsize=1)
def default_aliases() -> dict[str, str]:
    return load_aliases()


def count_vendor_spellings(records: Iterable[object]) -> Counter[str]:
    """Raw CNA vendor spellings, each counted once per record."""
    counts: Counter[str] = Counter()
    for record in records:
        containers = record.get("containers") if isinstance(record, dict) else None
        cna = containers.get("cna") if isinstance(containers, dict) else None
        affected = cna.get("affected") if isinstance(cna, dict) else None
        if not isinstance(affected, list):
            continue
        counts.update({
            a["vendor"] for a in affected
            if isinstance(a, dict) and isinstance(a.get("vendor"), str) and a["vendor"].strip()
        })
    return counts


class VendorNames:
    """Display name per vendor group, chosen over a whole data set."""

    def __init__(self, display_by_key: dict[str, str], aliases: Mapping[str, str] | None = None):
        self._display = display_by_key
        self._aliases = aliases

    @classmethod
    def from_counts(cls, counts: Mapping[str, int],
                    aliases: Mapping[str, str] | None = None) -> VendorNames:
        groups: dict[str, Counter[str]] = defaultdict(Counter)
        for raw, n in counts.items():
            spelling = original_spelling(raw)
            if spelling:
                groups[vendor_key(raw, aliases)][spelling] += n
        display = {
            key: min(spellings.items(), key=lambda kv: (-kv[1], kv[0]))[0]
            for key, spellings in groups.items()
        }
        return cls(display, aliases)

    def display(self, raw: object) -> str:
        return self._display.get(vendor_key(raw, self._aliases), original_spelling(raw))

    def __len__(self) -> int:
        return len(self._display)


def normalize_product(raw: object) -> str:
    return clean_name(raw)
