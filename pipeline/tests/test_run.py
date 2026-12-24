"""The pipeline command line runs end to end on fixtures (steps may be stubs in T02)."""

import subprocess
import sys
from pathlib import Path

import pytest

from pipeline import run

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_sample_all_returns_zero(capsys):
    assert run.main(["--sample", "all"]) == 0
    out = capsys.readouterr().out
    assert "fetch" in out and "build" in out


def test_sample_fetch_finds_every_fixture(capsys):
    assert run.main(["--sample", "fetch"]) == 0
    fixtures = sorted(p.stem for p in run.FIXTURE_DIR.glob("CVE-*.json"))
    assert fixtures, "no fixtures found"
    assert f"{len(fixtures)} records" in capsys.readouterr().out


def test_load_sample_records_returns_cve_json5(capsys):
    records = run.load_sample_records()
    assert records and all(r["dataType"] == "CVE_RECORD" for r in records)


class FakeSources:
    """One client for all four sources: CVE List via FakeGitHub, KEV/EPSS/CWE via FakeFeeds."""

    def __init__(self, github, feeds):
        self.github = github
        self.feeds = feeds

    @property
    def downloads(self):
        return self.github.downloads

    def get_json(self, url):
        return self.github.get_json(url)

    def download(self, url, dest, max_bytes=None):
        target = self.feeds if url in self.feeds.files else self.github
        return target.download(url, dest, max_bytes)


def _fake_github(release_files, feed_files=None, feed_fail=None):
    from pipeline.tests.test_cvelist_fetch import FakeGitHub
    from pipeline.tests.test_feed import FakeFeeds

    github = FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": release_files})
    return FakeSources(github, FakeFeeds(files=feed_files, fail=feed_fail))


def test_sample_fetch_loads_every_feed_fixture(capsys):
    assert run.main(["--sample", "fetch"]) == 0
    out = capsys.readouterr().out
    assert "KEV: 7 records (2026.12.23)" in out
    assert "EPSS: 13 records (2026-12-23)" in out
    assert "CWE: 20 records (5.1)" in out


GOOD_RELEASE = {
    "2026-12-20_all_CVEs_at_midnight.zip.zip": "2026-12-20_all_CVEs_at_midnight.zip.zip",
    "2026-12-20_delta_CVEs_at_1300Z.zip": "2026-12-20_delta_CVEs_at_1300Z.zip",
}


def test_fetch_downloads_cve_list_into_the_cache_dir(tmp_path, capsys):
    gh = _fake_github(GOOD_RELEASE)
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 0
    out = capsys.readouterr().out
    assert "cve_2026-12-20_1300Z" in out and "2 file(s)" in out
    assert (tmp_path / "cvelist" / "state.json").is_file()


def test_fetch_downloads_all_three_feeds_into_the_cache_dir(tmp_path, capsys):
    gh = _fake_github(GOOD_RELEASE)
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 0
    out = capsys.readouterr().out
    for line in ("KEV: 7 records", "EPSS: 13 records", "CWE: 20 records"):
        assert line in out
    for name in ("kev.json", "epss.csv.gz", "cwec.xml.zip"):
        assert (tmp_path / name).is_file()


@pytest.mark.parametrize("source", ["KEV", "EPSS", "CWE"])
def test_a_broken_feed_fails_loudly_and_names_the_source(tmp_path, capsys, source):
    from pipeline.sources import cwe, epss, kev

    url = {"KEV": kev.KEV_URL, "EPSS": epss.EPSS_URL, "CWE": cwe.CWE_URL}[source]
    gh = _fake_github(GOOD_RELEASE, feed_files={url: b"garbage"})
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 1
    assert f"fetch: error: {source}: " in capsys.readouterr().err


@pytest.mark.parametrize("source", ["KEV", "EPSS", "CWE"])
def test_a_missing_feed_fails_loudly_and_names_the_source(tmp_path, capsys, source):
    from pipeline.sources import cwe, epss, kev
    from pipeline.sources.http import FetchError

    url = {"KEV": kev.KEV_URL, "EPSS": epss.EPSS_URL, "CWE": cwe.CWE_URL}[source]
    gh = _fake_github(GOOD_RELEASE, feed_fail={url: FetchError(f"{url}: HTTP 404")})
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 1
    err = capsys.readouterr().err
    assert f"fetch: error: {source}: " in err and "HTTP 404" in err


def test_second_fetch_reports_nothing_downloaded(tmp_path, capsys):
    run.main(["--cache-dir", str(tmp_path), "fetch"], client=_fake_github(GOOD_RELEASE))
    capsys.readouterr()
    gh = _fake_github(GOOD_RELEASE)
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 0
    assert gh.downloads == []
    assert "up to date" in capsys.readouterr().out


def test_fetch_fails_loudly_on_a_corrupt_zip(tmp_path, capsys):
    gh = _fake_github({**GOOD_RELEASE, "2026-12-20_delta_CVEs_at_1300Z.zip": "bad_crc.zip"})
    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=gh) == 1
    err = capsys.readouterr().err
    assert "fetch: error" in err and "corrupt" in err.lower()


def test_fetch_fails_loudly_on_a_network_error(tmp_path, capsys):
    from pipeline.sources.http import FetchError

    class Down:
        def get_json(self, url):
            raise FetchError(f"{url}: failed after 5 attempts")

    assert run.main(["--cache-dir", str(tmp_path), "fetch"], client=Down()) == 1
    assert "failed after 5 attempts" in capsys.readouterr().err


def test_sample_fetch_never_uses_the_client(tmp_path):
    class Exploding:
        def __getattr__(self, name):
            raise AssertionError("sample mode must not fetch")

    assert run.main(["--sample", "--cache-dir", str(tmp_path), "fetch"], client=Exploding()) == 0
    assert not (tmp_path / "cvelist").exists()


def test_sample_build_normalises_and_validates_every_fixture(capsys):
    assert run.main(["--sample", "build"]) == 0
    out = capsys.readouterr().out
    assert "build: normalised 13 records (12 published, 1 rejected)" in out
    assert "all valid against schema v1" in out


def test_build_from_the_fetch_cache(tmp_path, capsys):
    run.main(["--cache-dir", str(tmp_path), "fetch"], client=_fake_github(GOOD_RELEASE))
    capsys.readouterr()
    assert run.main(["--cache-dir", str(tmp_path), "build"]) == 0
    # the CVE List fixture release holds 4 records (baseline 3 + 1 new in the delta)
    assert "build: normalised 4 records (4 published, 0 rejected)" in capsys.readouterr().out


def test_build_without_a_fetch_cache_fails_clearly(tmp_path, capsys):
    assert run.main(["--cache-dir", str(tmp_path), "build"]) == 1
    err = capsys.readouterr().err
    assert "build: error" in err and "run fetch first" in err


def test_build_fails_loudly_on_a_record_that_cannot_be_normalised(tmp_path, capsys, monkeypatch):
    bad = run.load_sample_records()
    bad[0]["cveMetadata"]["cveId"] = "<script>"
    monkeypatch.setattr(run, "load_sample_records", lambda: bad)
    assert run.main(["--sample", "build"]) == 1
    assert "build: error" in capsys.readouterr().err


def test_build_fails_loudly_on_a_schema_invalid_record(capsys, monkeypatch):
    from pipeline import normalize as normalize_module

    real = normalize_module.normalize

    def broken(*args, **kwargs):
        record = real(*args, **kwargs)
        record["references"] = ["http://not-https.example"]
        return record

    monkeypatch.setattr(run, "normalize", broken)
    assert run.main(["--sample", "build"]) == 1
    err = capsys.readouterr().err
    assert "build: error" in err and "schema" in err


def test_default_cache_dir_is_dot_cache_at_repo_root():
    assert run.DEFAULT_CACHE_DIR == REPO_ROOT / ".cache"


def test_subcommand_is_required():
    with pytest.raises(SystemExit) as exc:
        run.main([])
    assert exc.value.code != 0


def test_runs_as_a_module():
    result = subprocess.run(  # noqa: S603 - fixed arguments, our own module
        [sys.executable, "-m", "pipeline.run", "--sample", "all"],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stderr
