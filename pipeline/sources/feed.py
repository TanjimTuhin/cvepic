"""Shared step for the single-file sources (KEV, EPSS, CWE): download -> parse -> replace.

The new file replaces the cached copy only after it parsed cleanly. Any failure raises an error
whose message starts with the source name ("KEV: ..."); nothing falls back to old data silently.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from pipeline.sources.http import FetchError


class FeedError(FetchError):
    """A source file was fetched but its content is missing, malformed or empty."""


class Downloader(Protocol):
    def download(self, url: str, dest: Path, max_bytes: int | None = None) -> int: ...


@dataclass(frozen=True)
class Feed:
    name: str  # "KEV", "EPSS", "CWE"
    version: str | None  # catalog version or score date, as the source states it
    records: dict[str, Any]  # keyed by CVE ID or CWE ID


def fail(name: str, message: str) -> FeedError:
    return FeedError(f"{name}: {message}")


def fetch_feed(
    client: Downloader,
    *,
    name: str,
    url: str,
    dest: Path,
    max_bytes: int,
    parse: Callable[[Path], Feed],
) -> Feed:
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    new = dest.with_name(dest.name + ".new")
    try:
        try:
            client.download(url, new, max_bytes=max_bytes)
        except FetchError as exc:
            raise FetchError(f"{name}: {exc}") from exc
        feed = parse(new)
        os.replace(new, dest)
        return feed
    finally:
        new.unlink(missing_ok=True)
