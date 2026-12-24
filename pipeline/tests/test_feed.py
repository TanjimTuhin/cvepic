"""Shared feed fetch: download -> parse -> replace; failures are clear and keep the old file."""

import shutil
from pathlib import Path

import pytest

from pipeline.sources import cwe, epss, kev
from pipeline.sources.feed import FeedError
from pipeline.sources.http import FetchError

FEEDS = Path(__file__).resolve().parent / "fixtures" / "feeds"
SOURCES = {
    kev.KEV_URL: "kev.json",
    epss.EPSS_URL: "epss.csv.gz",
    cwe.CWE_URL: "cwec.xml.zip",
}


class FakeFeeds:
    """Same download() as HttpClient; serves fixture files by URL, or a chosen failure."""

    def __init__(self, files=None, fail=None):
        self.files = {**SOURCES, **(files or {})}
        self.fail = fail or {}
        self.calls = []

    def download(self, url, dest, max_bytes=None):
        self.calls.append((url, max_bytes))
        if url in self.fail:
            raise self.fail[url]
        src = self.files[url]
        if isinstance(src, bytes):
            Path(dest).write_bytes(src)
        else:
            shutil.copyfile(FEEDS / src, dest)
        return Path(dest).stat().st_size


FETCHERS = [
    (kev.fetch_kev, kev.KEV_URL, "kev.json", "KEV", 7),
    (epss.fetch_epss, epss.EPSS_URL, "epss.csv.gz", "EPSS", 13),
    (cwe.fetch_cwe, cwe.CWE_URL, "cwec.xml.zip", "CWE", 21),
]


@pytest.mark.parametrize(("fetch", "url", "filename", "name", "count"), FETCHERS)
def test_fetch_downloads_parses_and_keeps_the_file(tmp_path, fetch, url, filename, name, count):
    client = FakeFeeds()
    feed = fetch(tmp_path, client)
    assert feed.name == name and len(feed.records) == count
    assert (tmp_path / filename).read_bytes() == (FEEDS / filename).read_bytes()
    assert [c[0] for c in client.calls] == [url]
    assert client.calls[0][1] and client.calls[0][1] >= 10_000_000  # size cap is set
    assert sorted(p.name for p in tmp_path.iterdir()) == [filename]  # no leftovers


@pytest.mark.parametrize(("fetch", "url", "filename", "name", "count"), FETCHERS)
def test_bad_download_keeps_the_previous_file(tmp_path, fetch, url, filename, name, count):
    fetch(tmp_path, FakeFeeds())
    before = (tmp_path / filename).read_bytes()
    with pytest.raises(FeedError, match=f"^{name}: "):
        fetch(tmp_path, FakeFeeds(files={url: b"<html>error page</html>"}))
    assert (tmp_path / filename).read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == [filename]


@pytest.mark.parametrize(("fetch", "url", "filename", "name", "count"), FETCHERS)
def test_missing_source_is_a_clear_error(tmp_path, fetch, url, filename, name, count):
    client = FakeFeeds(fail={url: FetchError(f"{url}: HTTP 404")})
    with pytest.raises(FetchError, match=f"^{name}: .*HTTP 404"):
        fetch(tmp_path, client)
    assert not (tmp_path / filename).exists()


@pytest.mark.parametrize(("fetch", "url", "filename", "name", "count"), FETCHERS)
def test_failed_network_is_a_clear_error(tmp_path, fetch, url, filename, name, count):
    client = FakeFeeds(fail={url: FetchError(f"{url}: failed after 5 attempts")})
    with pytest.raises(FetchError, match=f"^{name}: .*failed after 5 attempts"):
        fetch(tmp_path, client)


@pytest.mark.parametrize(("fetch", "url", "filename", "name", "count"), FETCHERS)
def test_cache_dir_is_created(tmp_path, fetch, url, filename, name, count):
    fetch(tmp_path / "new" / "dir", FakeFeeds())
    assert (tmp_path / "new" / "dir" / filename).is_file()


def test_feed_error_is_a_fetch_error():
    assert issubclass(FeedError, FetchError)
