"""Fetch CVE List V5 (github.com/CVEProject/cvelistV5) with incremental updates.

Release layout (checked 2026-12-23):
- `cve_YYYY-MM-DD_HHMMZ` (hourly): the day's midnight baseline `*_all_CVEs_at_midnight.zip.zip`
  (a zip holding one zip of `cves/**/CVE-*.json`) and a delta `*_delta_CVEs_at_HHMMZ.zip`
  (`deltaCves/CVE-*.json`) with every record added or changed since that midnight.
- `cve_YYYY-MM-DD_at_end_of_day`: the delta for that whole day.

Local store (kept between CI runs in the Actions cache):
    <cache>/cvelist/baseline.zip   inner baseline zip, as published
    <cache>/cvelist/delta/         records from deltas; they win over the baseline
    <cache>/cvelist/state.json     {"baseline": date of baseline.zip, "release": last tag applied}

A fresh start (first run, long gap, old baseline) needs a baseline zip. End-of-day releases have
none, so when the latest release is one, the store starts from the newest listed release that has
a baseline and applies the deltas from there to the latest (T07).

Every asset is downloaded and checked before anything is applied, so a corrupt or missing file
leaves the store and state as they were. state.json is removed while applying and written last;
a run that dies mid-apply therefore starts over with a fresh baseline next time.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

from pipeline.sources.http import FetchError

API = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
DOWNLOAD_PREFIX = "https://github.com/CVEProject/cvelistV5/releases/download/"
MAX_GAP_DAYS = 7
MAX_BASELINE_AGE_DAYS = 30

_TAG_RE = re.compile(r"^cve_(\d{4}-\d{2}-\d{2})_(?:(\d{4})Z|at_end_of_day)$")
_CVE_FILE_RE = re.compile(r"^(CVE-\d{4}-\d{4,})\.json$")
_ASSET_MARKERS = {"baseline": "_all_CVEs_at_midnight", "delta": "_delta_CVEs_at_"}

Kind = Literal["baseline", "delta"]


class CorruptZipError(FetchError):
    """A downloaded zip is damaged or not what a cvelistV5 release should contain."""


class Client(Protocol):
    def get_json(self, url: str) -> Any: ...
    def download(self, url: str, dest: Path, max_bytes: int | None = None) -> int: ...


# --- releases ---------------------------------------------------------------

@dataclass(frozen=True)
class Release:
    tag: str
    day: date
    hour: str | None  # "1700" for hourly releases, None for end-of-day

    @property
    def is_end_of_day(self) -> bool:
        return self.hour is None

    @classmethod
    def end_of_day(cls, day: date) -> Release:
        return cls(tag=f"cve_{day.isoformat()}_at_end_of_day", day=day, hour=None)


def parse_tag(tag: str) -> Release:
    m = _TAG_RE.match(tag) if isinstance(tag, str) else None
    if not m:
        raise ValueError(f"unknown cvelistV5 release tag: {tag!r}")
    try:
        day = date.fromisoformat(m.group(1))
    except ValueError as exc:
        raise ValueError(f"unknown cvelistV5 release tag: {tag!r}") from exc
    return Release(tag=tag, day=day, hour=m.group(2))


def find_asset(release: Any, kind: Kind) -> dict:
    """The release's baseline or delta asset. The API response is untrusted: check its shape."""
    if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
        raise ValueError("malformed release JSON: no assets list")
    marker = _ASSET_MARKERS[kind]
    for asset in release["assets"]:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            raise ValueError(f"malformed asset in release {release.get('tag_name')!r}")
        name = asset["name"]
        if marker in name and name.endswith(".zip"):
            size = asset.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise ValueError(f"malformed size for asset {name!r}")
            if not isinstance(asset.get("browser_download_url"), str):
                raise ValueError(f"malformed download URL for asset {name!r}")
            return asset
    raise ValueError(f"no {kind} asset in release {release.get('tag_name')!r}")


# --- planning ---------------------------------------------------------------

@dataclass(frozen=True)
class State:
    baseline: date | None
    release: str | None


@dataclass(frozen=True)
class Step:
    kind: Kind
    tag: str  # the release whose asset is downloaded


def plan_updates(
    state: State | None,
    latest: Release,
    *,
    have_store: bool,
    max_gap_days: int = MAX_GAP_DAYS,
    max_baseline_age_days: int = MAX_BASELINE_AGE_DAYS,
) -> list[Step]:
    """The downloads needed to bring the store from `state` up to `latest`. Pure function."""
    full = [Step("baseline", latest.tag), Step("delta", latest.tag)]
    if state is None or not have_store or state.release is None or state.baseline is None:
        return full
    if state.release == latest.tag:
        return []
    try:
        last = parse_tag(state.release)
    except ValueError:
        return full
    if (
        last.day > latest.day
        or (latest.day - last.day).days > max_gap_days
        or (latest.day - state.baseline).days > max_baseline_age_days
    ):
        return full

    day = last.day + timedelta(days=1) if last.is_end_of_day else last.day
    steps = []
    while day < latest.day:
        steps.append(Step("delta", Release.end_of_day(day).tag))
        day += timedelta(days=1)
    steps.append(Step("delta", latest.tag))
    return steps


def _order(release: Release) -> tuple[date, str]:
    return release.day, release.hour or "2400"  # end of day comes after every hour


def pick_baseline_release(
    listing: Any, latest: Release, *, max_gap_days: int = MAX_GAP_DAYS,
) -> Release:
    """The newest release in the API's release list that has a baseline asset and is not newer
    than `latest` or more than `max_gap_days` older. Tags that are not cvelistV5 release tags are
    ignored; anything else malformed raises ValueError."""
    if not isinstance(listing, list):
        raise ValueError("malformed release list: not a list")
    candidates = []
    for item in listing:
        if not isinstance(item, dict) or not isinstance(item.get("tag_name"), str):
            raise ValueError("malformed release list: entry without a tag")
        try:
            release = parse_tag(item["tag_name"])
        except ValueError:
            continue
        if _order(release) > _order(latest) or (latest.day - release.day).days > max_gap_days:
            continue
        try:
            find_asset(item, "baseline")
        except ValueError as exc:
            if str(exc).startswith("no baseline asset"):
                continue
            raise
        candidates.append(release)
    if not candidates:
        raise ValueError(f"no release with a baseline among the {len(listing)} newest releases "
                         f"from the last {max_gap_days} days before {latest.tag}")
    return max(candidates, key=_order)


# --- zip checks -------------------------------------------------------------

def _open_checked(path: Path) -> zipfile.ZipFile:
    """Open a zip and verify every member's CRC; raise CorruptZipError on any damage."""
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise CorruptZipError(f"corrupt zip {path.name}: {exc}") from exc
    try:
        bad = z.testzip()
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError) as exc:
        z.close()
        raise CorruptZipError(f"corrupt zip {path.name}: {exc}") from exc
    if bad is not None:
        z.close()
        raise CorruptZipError(f"corrupt zip {path.name}: bad CRC in {bad}")
    return z


def _cve_id(member: str) -> str | None:
    m = _CVE_FILE_RE.match(member.rsplit("/", 1)[-1])
    return m.group(1) if m else None


def prepare_baseline(outer: Path, dest_inner: Path) -> int:
    """Check the outer zip, unpack its single inner zip to dest_inner, check it, count records."""
    with _open_checked(outer) as z:
        inner_names = [n for n in z.namelist() if n.endswith(".zip")]
        if len(inner_names) != 1:
            raise CorruptZipError(
                f"corrupt zip {outer.name}: expected one inner zip, found {len(inner_names)}"
            )
        part = dest_inner.with_name(dest_inner.name + ".part")
        with z.open(inner_names[0]) as src, open(part, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
    try:
        with _open_checked(part) as inner:
            count = sum(1 for n in inner.namelist() if _cve_id(n))
        if count == 0:
            raise CorruptZipError(f"corrupt zip {outer.name}: inner zip has no CVE records")
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, dest_inner)
    return count


def read_delta(path: Path) -> dict[str, Any]:
    """Check a delta zip and return its records by CVE ID (only CVE-*.json members)."""
    records: dict[str, Any] = {}
    with _open_checked(path) as z:
        for name in z.namelist():
            cve_id = _cve_id(name)
            if not cve_id:
                continue
            try:
                records[cve_id] = json.loads(z.read(name))
            except (ValueError, UnicodeDecodeError) as exc:
                raise CorruptZipError(f"corrupt zip {path.name}: {name} is not JSON") from exc
    return records


# --- store ------------------------------------------------------------------

class Store:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.baseline_path = self.root / "baseline.zip"
        self.delta_dir = self.root / "delta"
        self.state_path = self.root / "state.json"
        self.downloads_dir = self.root / "downloads"

    def has_baseline(self) -> bool:
        return self.baseline_path.is_file()

    def install_baseline(self, inner: Path) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        os.replace(inner, self.baseline_path)
        shutil.rmtree(self.delta_dir, ignore_errors=True)

    def apply_delta(self, records: dict[str, Any]) -> int:
        self.delta_dir.mkdir(parents=True, exist_ok=True)
        for cve_id, record in records.items():
            if not _CVE_FILE_RE.match(f"{cve_id}.json"):
                raise ValueError(f"bad CVE ID {cve_id!r}")
            (self.delta_dir / f"{cve_id}.json").write_text(json.dumps(record), encoding="utf-8")
        return len(records)

    def iter_records(self) -> Iterator[dict]:
        """Every record once: delta records first, then baseline records not overridden."""
        seen: set[str] = set()
        if self.delta_dir.is_dir():
            for p in sorted(self.delta_dir.glob("CVE-*.json")):
                seen.add(p.stem)
                yield json.loads(p.read_text(encoding="utf-8"))
        if self.has_baseline():
            with zipfile.ZipFile(self.baseline_path) as z:
                for name in z.namelist():
                    cve_id = _cve_id(name)
                    if cve_id and cve_id not in seen:
                        yield json.loads(z.read(name))

    def load_state(self) -> State | None:
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            return State(baseline=date.fromisoformat(raw["baseline"]), release=raw["release"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def save_state(self, state: State) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        data = {
            "baseline": state.baseline.isoformat() if state.baseline else None,
            "release": state.release,
        }
        part = self.state_path.with_name("state.json.part")
        part.write_text(json.dumps(data), encoding="utf-8")
        os.replace(part, self.state_path)

    def clear_state(self) -> None:
        self.state_path.unlink(missing_ok=True)


# --- fetch ------------------------------------------------------------------

@dataclass
class FetchResult:
    release: str
    downloaded: list[str] = field(default_factory=list)

    @property
    def up_to_date(self) -> bool:
        return not self.downloaded


def _fresh_start(client: Client, latest: Release, releases: dict[str, dict]) -> list[Step]:
    """Steps for a fresh store: the latest release's baseline if it has one, else the newest
    listed release's baseline and delta followed by the deltas up to the latest."""
    try:
        find_asset(releases[latest.tag], "baseline")
        return [Step("baseline", latest.tag), Step("delta", latest.tag)]
    except ValueError as exc:
        if not str(exc).startswith("no baseline asset"):
            raise FetchError(str(exc)) from exc
    listing = client.get_json(f"{API}?per_page=100")
    try:
        base = pick_baseline_release(listing, latest)
    except ValueError as exc:
        raise FetchError(str(exc)) from exc
    releases.update({r["tag_name"]: r for r in listing if r["tag_name"] == base.tag})
    rest = plan_updates(State(baseline=base.day, release=base.tag), latest, have_store=True)
    return [Step("baseline", base.tag), Step("delta", base.tag), *rest]


def fetch_cvelist(cache_dir: Path, client: Client) -> FetchResult:
    """Bring <cache_dir>/cvelist up to the latest cvelistV5 release, downloading only what's new."""
    store = Store(Path(cache_dir) / "cvelist")
    releases: dict[str, dict] = {}

    latest_json = client.get_json(f"{API}/latest")
    try:
        latest = parse_tag(latest_json.get("tag_name"))
    except (ValueError, AttributeError) as exc:
        raise FetchError(str(exc)) from exc
    releases[latest.tag] = latest_json

    state = store.load_state()
    steps = plan_updates(state, latest, have_store=store.has_baseline())
    result = FetchResult(release=latest.tag)
    if not steps:
        return result
    if steps[0].kind == "baseline":
        steps = _fresh_start(client, latest, releases)

    # 1. Download and check everything.
    shutil.rmtree(store.downloads_dir, ignore_errors=True)
    store.downloads_dir.mkdir(parents=True)
    staged: list[tuple[Kind, Any]] = []
    try:
        for i, step in enumerate(steps):
            if step.tag not in releases:
                releases[step.tag] = client.get_json(f"{API}/tags/{step.tag}")
            try:
                asset = find_asset(releases[step.tag], step.kind)
            except ValueError as exc:
                raise FetchError(str(exc)) from exc
            url = asset["browser_download_url"]
            if not url.startswith(f"{DOWNLOAD_PREFIX}{step.tag}/"):
                raise FetchError(f"unexpected download URL for {step.tag}: {url!r}")
            path = store.downloads_dir / f"{i:02d}-{step.kind}.zip"
            client.download(url, path, max_bytes=asset["size"])
            if path.stat().st_size != asset["size"]:
                raise CorruptZipError(
                    f"corrupt zip {asset['name']}: size {path.stat().st_size} "
                    f"differs from the release listing ({asset['size']})"
                )
            if step.kind == "baseline":
                inner = store.downloads_dir / f"{i:02d}-inner.zip"
                prepare_baseline(path, inner)
                path.unlink()
                staged.append(("baseline", (inner, parse_tag(step.tag).day)))
            else:
                staged.append(("delta", read_delta(path)))
            result.downloaded.append(asset["name"])

        # 2. Apply. Without state.json a crash here means a fresh start next run.
        store.clear_state()
        baseline = state.baseline if state else None
        for kind, payload in staged:
            if kind == "baseline":
                inner, baseline = payload
                store.install_baseline(inner)
            else:
                store.apply_delta(payload)
        store.save_state(State(baseline=baseline, release=latest.tag))
    finally:
        shutil.rmtree(store.downloads_dir, ignore_errors=True)
    return result
