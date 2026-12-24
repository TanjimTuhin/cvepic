"""End-to-end CVE List fetch against a fake GitHub that serves the recorded fixture zips."""

import shutil
from datetime import date
from pathlib import Path

import pytest

from pipeline.sources.cvelist import (
    DOWNLOAD_PREFIX,
    CorruptZipError,
    State,
    Store,
    fetch_cvelist,
)
from pipeline.sources.http import FetchError

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cvelist"
API = "https://api.github.com/repos/CVEProject/cvelistV5/releases"

DAY1_BASELINE = "2026-12-20_all_CVEs_at_midnight.zip.zip"
DAY1_1300 = "2026-12-20_delta_CVEs_at_1300Z.zip"
DAY1_EOD = "2026-12-20_delta_CVEs_at_end_of_day.zip"
DAY2_0900 = "2026-12-21_delta_CVEs_at_0900Z.zip"
DAY2_EOD = "2026-12-21_delta_CVEs_at_end_of_day.zip"
RELEASE_LIST = f"{API}?per_page=100"


class FakeGitHub:
    """Same interface as HttpClient. `releases` maps tag -> {asset name: fixture file name}."""

    def __init__(self, latest, releases, sizes=None):
        self.latest = latest
        self.releases = releases
        self.sizes = sizes or {}
        self.downloads = []
        self.max_bytes = []
        self.api_calls = []
        self.listing = None  # override the release list the API returns

    def release_json(self, tag):
        assets = [
            {
                "name": name,
                "size": self.sizes.get(name, (FIXTURES / src).stat().st_size),
                "browser_download_url": f"{DOWNLOAD_PREFIX}{tag}/{name}",
            }
            for name, src in self.releases[tag].items()
        ]
        return {"tag_name": tag, "assets": assets}

    def get_json(self, url):
        self.api_calls.append(url)
        if url == f"{API}/latest":
            return self.release_json(self.latest)
        if url == RELEASE_LIST:
            if self.listing is not None:
                return self.listing
            return [self.release_json(t) for t in sorted(self.releases, reverse=True)]
        tag = url.removeprefix(f"{API}/tags/")
        if tag in self.releases:
            return self.release_json(tag)
        raise FetchError(f"{url}: HTTP 404")

    def download(self, url, dest, max_bytes=None):
        tag, name = url.removeprefix(DOWNLOAD_PREFIX).split("/")
        self.downloads.append(name)
        self.max_bytes.append(max_bytes)
        shutil.copyfile(FIXTURES / self.releases[tag][name], dest)
        return dest.stat().st_size


def day1_hourly(delta=DAY1_1300, delta_src=None):
    return {DAY1_BASELINE: DAY1_BASELINE, delta: delta_src or delta}


def ids(cache):
    return sorted(r["cveMetadata"]["cveId"] for r in Store(cache / "cvelist").iter_records())


def first_run(cache):
    gh = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": day1_hourly()})
    fetch_cvelist(cache, gh)
    return gh


def test_first_run_downloads_baseline_and_delta(tmp_path):
    gh = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": day1_hourly()})
    result = fetch_cvelist(tmp_path, gh)
    assert gh.downloads == [DAY1_BASELINE, DAY1_1300]
    assert result.release == "cve_2026-12-20_1300Z"
    assert result.downloaded == [DAY1_BASELINE, DAY1_1300]
    assert ids(tmp_path) == ["CVE-2020-11023", "CVE-2021-41773", "CVE-2023-34362", "CVE-2024-6670"]
    assert Store(tmp_path / "cvelist").load_state() == State(
        baseline=date(2026, 12, 20), release="cve_2026-12-20_1300Z"
    )


def test_second_run_with_no_new_release_downloads_nothing(tmp_path):
    first_run(tmp_path)
    gh = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": day1_hourly()})
    result = fetch_cvelist(tmp_path, gh)
    assert gh.downloads == []
    assert result.downloaded == []
    assert result.up_to_date
    assert gh.api_calls == [f"{API}/latest"]
    assert len(ids(tmp_path)) == 4


def test_newer_hour_downloads_only_the_delta(tmp_path):
    first_run(tmp_path)
    gh = FakeGitHub("cve_2026-12-20_1700Z", {
        "cve_2026-12-20_1700Z": day1_hourly("2026-12-20_delta_CVEs_at_1700Z.zip", DAY1_EOD),
    })
    fetch_cvelist(tmp_path, gh)
    assert gh.downloads == ["2026-12-20_delta_CVEs_at_1700Z.zip"]
    assert "CVE-2025-4123" in ids(tmp_path)


def test_next_day_downloads_end_of_day_then_todays_delta(tmp_path):
    first_run(tmp_path)
    gh = FakeGitHub("cve_2026-12-21_0900Z", {
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
        "cve_2026-12-21_0900Z": {
            "2026-12-21_all_CVEs_at_midnight.zip.zip": DAY1_BASELINE,
            DAY2_0900: DAY2_0900,
        },
    })
    fetch_cvelist(tmp_path, gh)
    assert gh.downloads == [DAY1_EOD, DAY2_0900]
    records = {r["cveMetadata"]["cveId"]: r for r in Store(tmp_path / "cvelist").iter_records()}
    assert "CVE-2025-4123" in records
    assert records["CVE-2021-41773"]["cveMetadata"]["dateUpdated"] == "2026-12-21T08:30:00.000Z"
    # The baseline we hold is still day 1's.
    assert Store(tmp_path / "cvelist").load_state() == State(
        baseline=date(2026, 12, 20), release="cve_2026-12-21_0900Z"
    )


def test_missing_end_of_day_release_fails_clearly_and_keeps_state(tmp_path):
    first_run(tmp_path)
    gh = FakeGitHub("cve_2026-12-21_0900Z", {
        "cve_2026-12-21_0900Z": {DAY2_0900: DAY2_0900},
    })
    with pytest.raises(FetchError, match="cve_2026-12-20_at_end_of_day"):
        fetch_cvelist(tmp_path, gh)
    assert Store(tmp_path / "cvelist").load_state().release == "cve_2026-12-20_1300Z"


@pytest.mark.parametrize("bad", ["truncated.zip", "bad_crc.zip", "bad_json_delta.zip"])
def test_corrupt_delta_fails_loudly_and_changes_nothing(tmp_path, bad):
    first_run(tmp_path)
    before = ids(tmp_path)
    gh = FakeGitHub("cve_2026-12-20_1700Z", {
        "cve_2026-12-20_1700Z": day1_hourly("2026-12-20_delta_CVEs_at_1700Z.zip", bad),
    })
    with pytest.raises(CorruptZipError):
        fetch_cvelist(tmp_path, gh)
    assert ids(tmp_path) == before
    assert Store(tmp_path / "cvelist").load_state().release == "cve_2026-12-20_1300Z"


def test_corrupt_baseline_on_first_run_fails_loudly(tmp_path):
    gh = FakeGitHub("cve_2026-12-20_1300Z", {
        "cve_2026-12-20_1300Z": {DAY1_BASELINE: "truncated.zip", DAY1_1300: DAY1_1300},
    })
    with pytest.raises(CorruptZipError):
        fetch_cvelist(tmp_path, gh)
    store = Store(tmp_path / "cvelist")
    assert store.load_state() is None and not store.has_baseline()


def test_size_different_from_the_release_listing_is_corrupt(tmp_path):
    gh = FakeGitHub(
        "cve_2026-12-20_1300Z",
        {"cve_2026-12-20_1300Z": day1_hourly()},
        sizes={DAY1_1300: 999_999},
    )
    with pytest.raises(CorruptZipError, match="size"):
        fetch_cvelist(tmp_path, gh)


def test_a_failed_later_step_leaves_the_old_store_usable(tmp_path):
    """Everything is downloaded and checked before anything is applied."""
    first_run(tmp_path)
    gh = FakeGitHub("cve_2026-12-21_0900Z", {
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
        "cve_2026-12-21_0900Z": {DAY2_0900: "bad_crc.zip"},
    })
    with pytest.raises(CorruptZipError):
        fetch_cvelist(tmp_path, gh)
    assert "CVE-2025-4123" not in ids(tmp_path)
    assert Store(tmp_path / "cvelist").load_state().release == "cve_2026-12-20_1300Z"


def test_download_urls_must_point_at_the_cvelist_repo(tmp_path):
    gh = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": day1_hourly()})
    original = gh.release_json

    def evil(tag):
        data = original(tag)
        data["assets"][0]["browser_download_url"] = "https://evil.example/x.zip"
        return data

    gh.release_json = evil
    with pytest.raises(FetchError, match="unexpected download URL"):
        fetch_cvelist(tmp_path, gh)
    assert gh.downloads == []


def test_downloads_are_cleaned_up(tmp_path):
    first_run(tmp_path)
    assert not list((tmp_path / "cvelist").glob("downloads/*"))


def test_downloads_are_capped_at_the_listed_size(tmp_path):
    gh = first_run(tmp_path / "a")
    sizes = [(FIXTURES / n).stat().st_size for n in (DAY1_BASELINE, DAY1_1300)]
    assert gh.max_bytes == sizes


@pytest.mark.parametrize("mangle", [
    lambda r: ["not", "a", "dict"],
    lambda r: {**r, "assets": "oops"},
    lambda r: {**r, "assets": ["oops"]},
    lambda r: {**r, "assets": [{**r["assets"][0], "name": 42}]},
    lambda r: {**r, "assets": [{k: v for k, v in r["assets"][0].items() if k != "size"}]},
    lambda r: {**r, "assets": [{**r["assets"][0], "size": "big"}]},
])
def test_malformed_release_json_fails_clearly(tmp_path, mangle):
    gh = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": day1_hourly()})
    original = gh.release_json
    gh.release_json = lambda tag: mangle(original(tag))
    with pytest.raises(FetchError):
        fetch_cvelist(tmp_path, gh)
    assert gh.downloads == []
    assert Store(tmp_path / "cvelist").load_state() is None


def test_unknown_latest_tag_fails_clearly(tmp_path):
    gh = FakeGitHub("weird-tag", {"weird-tag": day1_hourly()})
    with pytest.raises(FetchError, match="release tag"):
        fetch_cvelist(tmp_path, gh)


# --- first run when the latest release has no baseline (T07) ---------------

def test_first_run_falls_back_to_the_newest_release_with_a_baseline(tmp_path):
    gh = FakeGitHub("cve_2026-12-20_at_end_of_day", {
        "cve_2026-12-20_0900Z": day1_hourly("2026-12-20_delta_CVEs_at_0900Z.zip", DAY1_1300),
        "cve_2026-12-20_1300Z": day1_hourly(),
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
    })
    result = fetch_cvelist(tmp_path, gh)
    assert gh.downloads == [DAY1_BASELINE, DAY1_1300, DAY1_EOD]
    assert result.release == "cve_2026-12-20_at_end_of_day"
    assert "CVE-2025-4123" in ids(tmp_path)
    assert Store(tmp_path / "cvelist").load_state() == State(
        baseline=date(2026, 12, 20), release="cve_2026-12-20_at_end_of_day"
    )


def test_fallback_records_the_baseline_release_date_not_the_latest(tmp_path):
    gh = FakeGitHub("cve_2026-12-21_at_end_of_day", {
        "cve_2026-12-20_1300Z": day1_hourly(),
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
        "cve_2026-12-21_at_end_of_day": {DAY2_EOD: DAY2_0900},
    })
    fetch_cvelist(tmp_path, gh)
    assert gh.downloads == [DAY1_BASELINE, DAY1_1300, DAY1_EOD, DAY2_EOD]
    assert Store(tmp_path / "cvelist").load_state() == State(
        baseline=date(2026, 12, 20), release="cve_2026-12-21_at_end_of_day"
    )


def test_fallback_is_not_used_when_the_latest_release_has_a_baseline(tmp_path):
    gh = first_run(tmp_path)
    assert RELEASE_LIST not in gh.api_calls


def test_no_listed_release_with_a_baseline_fails_clearly_and_touches_nothing(tmp_path):
    gh = FakeGitHub("cve_2026-12-20_at_end_of_day", {
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
    })
    with pytest.raises(FetchError, match="no release with a baseline"):
        fetch_cvelist(tmp_path, gh)
    assert gh.downloads == []
    assert not (tmp_path / "cvelist" / "state.json").exists()


@pytest.mark.parametrize("listing", [{"not": "a list"}, ["not a release"], [{"assets": []}]])
def test_a_malformed_release_list_fails_clearly(tmp_path, listing):
    gh = FakeGitHub("cve_2026-12-20_at_end_of_day", {
        "cve_2026-12-20_at_end_of_day": {DAY1_EOD: DAY1_EOD},
    })
    gh.listing = listing
    with pytest.raises(FetchError, match="malformed release list"):
        fetch_cvelist(tmp_path, gh)
    assert gh.downloads == []
