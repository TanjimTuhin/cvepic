"""Vendor and product names (owner decision after T05, replacing "no suffix stripping").

Rule (`vendor_name`): plain text, lowercase; remove ™ and ®; commas become spaces and dots are
removed; trailing legal suffixes (inc, llc, ltd, ...) are removed while more than one word is
left; spaces collapsed.
Match key (`vendor_key`): the rule's name, mapped through vendor_aliases.yaml, without spaces,
hyphens, dots or a leading "@". Spellings with one key are one vendor.
Display name (`VendorNames`): the most common original spelling in the group, over the whole data
set (ties: the alphabetically first), as plain text with its case kept.
Slug (`url_slug`): the match key made URL-safe; it depends on the key only, never on the display
name, so it stays the same when the most common spelling changes. Vendor pages use it.
Products: same display rule, grouped per vendor; their key (`product_key`) is like the vendor key
but without legal-suffix removal or aliases.
vendor_aliases.yaml holds only what the rule cannot catch (renames), in rule form.
Placeholders (`is_placeholder_vendor`; owner decision at T06): "n/a", "unknown", "unspecified",
"none", "-" and the like, or no vendor at all, mean the CNA named no vendor. They get no display
name and no slug (both null), so no vendor page; the site shows "Vendor not specified".
Products use the same list (`is_placeholder`): product and productSlug null, "Product not
specified" on the site (owner decision after T06).
"""

from __future__ import annotations

import hashlib
import re
import string
import unicodedata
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
# Compared after vendor_name() and after punctuation is stripped from both ends
# ("[UNKNOWN]" -> "unknown", "*** n/a ***" -> "n/a", "na/" -> "na", "-" -> "").
PLACEHOLDER_VENDORS = frozenset({
    "", "n/a", "na", "n a", "unknown", "unspecified", "none", "null", "undefined", "tbd",
    "not applicable", "not specified", "not available",
})
_EDGE_PUNCT = string.punctuation + " "
_KEY_DROP_RE = re.compile(r"[\s.\-]+")
_PLAIN_SLUG_RE = re.compile(r"[a-z0-9]+")


def clean_name(name: object) -> str:
    """Plain text, lowercase, single spaces."""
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


def is_placeholder(raw: object) -> bool:
    """True when a vendor or product field names nothing (missing, empty, "n/a", "unknown", ...).
    The name is put in rule form first (lowercase, dots removed), then punctuation is stripped
    from both ends."""
    return vendor_name(raw).strip(_EDGE_PUNCT) in PLACEHOLDER_VENDORS


def is_placeholder_vendor(raw: object) -> bool:
    return is_placeholder(raw)


def _key(name: str) -> str:
    return _KEY_DROP_RE.sub("", name.removeprefix("@"))


def vendor_key(raw: object, aliases: Mapping[str, str] | None = None) -> str:
    table = default_aliases() if aliases is None else aliases
    key = _key(vendor_name(raw))
    return table.get(key, key)


def product_key(raw: object) -> str:
    text = clean_name(raw).replace("™", "").replace("®", "").replace(",", " ").replace(".", "")
    return _key(" ".join(text.split()))


def url_slug(key: str) -> str:
    """A URL-safe id from a match key: a-z, 0-9 and single hyphens.

    A key that is already only a-z and 0-9 is its own slug (most keys). Any other key gets a
    readable ASCII base plus 8 hex digits of its SHA-256, so keys that flatten to the same base
    (`a&b`, `a_b`) stay apart. Plain-key slugs never contain a hyphen, so the two kinds never meet.
    """
    if _PLAIN_SLUG_RE.fullmatch(key):
        return key
    ascii_text = unicodedata.normalize("NFKD", key).encode("ascii", "ignore").decode().lower()
    base = re.sub(r"[^a-z0-9]+", "-", ascii_text).strip("-")
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]
    return f"{base}-{digest}" if base else f"x-{digest}"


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


def _affected(record: object) -> list[dict]:
    containers = record.get("containers") if isinstance(record, dict) else None
    cna = containers.get("cna") if isinstance(containers, dict) else None
    affected = cna.get("affected") if isinstance(cna, dict) else None
    return [a for a in affected if isinstance(a, dict)] if isinstance(affected, list) else []


def _vendor_spellings(record: object) -> set[str]:
    return {
        a["vendor"] for a in _affected(record)
        if isinstance(a.get("vendor"), str) and a["vendor"].strip()
    }


def _product_spellings(record: object) -> set[tuple[str, str]]:
    return {
        (a["vendor"] if isinstance(a.get("vendor"), str) else "", a["product"])
        for a in _affected(record)
        if isinstance(a.get("product"), str) and a["product"].strip()
    }


def count_vendor_spellings(records: Iterable[object]) -> Counter[str]:
    """Raw CNA vendor spellings, each counted once per record."""
    counts: Counter[str] = Counter()
    for record in records:
        counts.update(_vendor_spellings(record))
    return counts


def count_product_spellings(records: Iterable[object]) -> Counter[tuple[str, str]]:
    """Raw (vendor, product) spellings, each counted once per record."""
    counts: Counter[tuple[str, str]] = Counter()
    for record in records:
        counts.update(_product_spellings(record))
    return counts


def _group_key(raw_vendor: object, aliases: Mapping[str, str] | None) -> str:
    """Vendor key for grouping products; all placeholder vendors share one group ("")."""
    return "" if is_placeholder_vendor(raw_vendor) else vendor_key(raw_vendor, aliases)


def _most_common(spellings: Counter[str]) -> str:
    return min(spellings.items(), key=lambda kv: (-kv[1], kv[0]))[0]


def _check_unique_slugs(keys: Iterable[str], what: str) -> None:
    seen: dict[str, str] = {}
    for key in sorted(keys):
        slug = url_slug(key)
        if slug in seen:
            raise ValueError(f"{what} keys {seen[slug]!r} and {key!r} have the same slug {slug!r}")
        seen[slug] = key


class VendorNames:
    """Display names and slugs per vendor group (and per product within a vendor), chosen over
    a whole data set."""

    def __init__(self, vendors: dict[str, str], products: dict[tuple[str, str], str],
                 aliases: Mapping[str, str] | None = None):
        self._vendors = vendors
        self._products = products
        self._aliases = aliases

    @classmethod
    def from_counts(cls, vendor_counts: Mapping[str, int],
                    product_counts: Mapping[tuple[str, str], int] | None = None,
                    aliases: Mapping[str, str] | None = None) -> VendorNames:
        """Raises ValueError if two groups would get the same slug (they would share a page)."""
        groups: dict[str, Counter[str]] = defaultdict(Counter)
        for raw, n in vendor_counts.items():
            spelling = original_spelling(raw)
            if spelling and not is_placeholder_vendor(raw):
                groups[vendor_key(raw, aliases)][spelling] += n
        _check_unique_slugs(groups, "vendor")
        products: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        for (raw_vendor, raw_product), n in (product_counts or {}).items():
            spelling = original_spelling(raw_product)
            if spelling and not is_placeholder(raw_product):
                products[(_group_key(raw_vendor, aliases), product_key(raw_product))][spelling] += n
        by_vendor: dict[str, list[str]] = defaultdict(list)
        for vkey, pkey in products:
            by_vendor[vkey].append(pkey)
        for vkey, pkeys in by_vendor.items():
            _check_unique_slugs(pkeys, f"product (vendor {vkey!r})")
        return cls(
            {k: _most_common(c) for k, c in groups.items()},
            {k: _most_common(c) for k, c in products.items()},
            aliases,
        )

    @classmethod
    def from_records(cls, records: Iterable[object],
                     aliases: Mapping[str, str] | None = None) -> VendorNames:
        """Count vendor and product spellings in one pass over `records`."""
        vendor_counts: Counter[str] = Counter()
        product_counts: Counter[tuple[str, str]] = Counter()
        for record in records:
            vendor_counts.update(_vendor_spellings(record))
            product_counts.update(_product_spellings(record))
        return cls.from_counts(vendor_counts, product_counts, aliases)

    def display(self, raw: object) -> str | None:
        """The vendor's display name, or None for a placeholder (no vendor named)."""
        if is_placeholder_vendor(raw):
            return None
        return self._vendors.get(vendor_key(raw, self._aliases), original_spelling(raw))

    def slug(self, raw: object) -> str | None:
        """The vendor's slug, or None for a placeholder: placeholders get no vendor page."""
        return None if is_placeholder_vendor(raw) else url_slug(vendor_key(raw, self._aliases))

    def product_display(self, raw_vendor: object, raw_product: object) -> str | None:
        """The product's display name, or None for a placeholder (no product named)."""
        if is_placeholder(raw_product):
            return None
        key = (_group_key(raw_vendor, self._aliases), product_key(raw_product))
        return self._products.get(key, original_spelling(raw_product))

    def product_slug(self, raw_product: object) -> str | None:
        return None if is_placeholder(raw_product) else url_slug(product_key(raw_product))

    def __len__(self) -> int:
        return len(self._vendors)

