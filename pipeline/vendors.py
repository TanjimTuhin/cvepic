"""Vendor and product names: plain text, lowercase, trimmed, single spaces; vendors mapped through
pipeline/vendor_aliases.yaml (canonical name -> list of other spellings).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from pipeline.clean import strip_html

ALIASES_PATH = Path(__file__).resolve().parent / "vendor_aliases.yaml"


def clean_name(name: object) -> str:
    return strip_html(name).lower() if isinstance(name, str) else ""


def load_aliases(path: Path = ALIASES_PATH) -> dict[str, str]:
    """Return {alias: canonical}. The file is checked strictly; any problem is a ValueError."""
    name = Path(path).name
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{name}: expected a mapping of canonical name -> list of aliases")
    out: dict[str, str] = {}
    for canonical, aliases in data.items():
        if not isinstance(canonical, str) or not canonical:
            raise ValueError(f"{name}: empty or non-text canonical name {canonical!r}")
        if canonical != clean_name(canonical):
            raise ValueError(f"{name}: canonical name not normalised: {canonical!r}")
        if not isinstance(aliases, list):
            raise ValueError(f"{name}: aliases of {canonical!r} must be a list")
        for alias in aliases:
            if not isinstance(alias, str) or alias != clean_name(alias) or not alias:
                raise ValueError(f"{name}: alias not normalised: {alias!r}")
            if alias == canonical:
                raise ValueError(f"{name}: {canonical!r} lists itself as an alias")
            if alias in out:
                raise ValueError(f"{name}: alias {alias!r} appears more than once")
            out[alias] = canonical
    clash = sorted(set(out) & set(data))
    if clash:
        raise ValueError(f"{name}: {clash[0]!r} is an alias and also a canonical name")
    return out


@lru_cache(maxsize=1)
def default_aliases() -> dict[str, str]:
    return load_aliases()


def normalize_vendor(raw: object, aliases: dict[str, str] | None = None) -> str:
    table = default_aliases() if aliases is None else aliases
    name = clean_name(raw)
    return table.get(name, name)


def normalize_product(raw: object) -> str:
    return clean_name(raw)
