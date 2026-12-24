"""The pipeline command line runs end to end on fixtures (steps may be stubs in T02)."""

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline import run

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _out_dir_in_tmp(tmp_path, monkeypatch):
    """Builds in these tests write to a temporary directory, never to build/data in the repo."""
    monkeypatch.setattr(run, "DEFAULT_OUT_DIR", tmp_path / "out" / "data")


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
    assert "CWE: 21 records (5.1)" in out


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
    for line in ("KEV: 7 records", "EPSS: 13 records", "CWE: 21 records"):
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
    assert "build: normalised 15 records (14 published, 1 rejected)" in out
    assert "all valid against schema v1" in out
    assert "build: engine for 10 published records (cwe 8, cwe-parent 1, inferred 1)" in out
    assert (run.DEFAULT_OUT_DIR / "meta.json.gz").is_file()


def test_build_writes_to_out_with_the_given_date(tmp_path, capsys):
    out = tmp_path / "elsewhere"
    assert run.main(["--sample", "build", "--out", str(out), "--date", "2026-01-31"]) == 0
    meta = json.loads(gzip.decompress((out / "meta.json.gz").read_bytes()))
    assert meta["updated"] == "2026-01-31"
    assert meta["sources"] == {"cveList": None, "kev": "2026.12.23", "epss": "2026-12-23",
                               "cwe": "5.1"}
    shard = json.loads(gzip.decompress((out / "cve/2021/83.json.gz").read_bytes()))
    assert shard["CVE-2021-41773"]["featured"] is True
    assert shard["CVE-2021-41773"]["engine"] == "traversal"


def test_build_date_defaults_to_today_utc(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(run, "_today", lambda: "2030-02-03")
    assert run.main(["--sample", "build"]) == 0
    meta = json.loads(gzip.decompress((run.DEFAULT_OUT_DIR / "meta.json.gz").read_bytes()))
    assert meta["updated"] == "2030-02-03"


@pytest.mark.parametrize("value", ["2026-13-01", "26-01-01", "today", "2026-1-1", "2026-01-01x"])
def test_bad_build_dates_are_rejected(value, capsys):
    with pytest.raises(SystemExit):
        run.main(["--sample", "build", "--date", value])


def test_build_refuses_to_replace_a_directory_that_is_not_a_build(tmp_path, capsys):
    out = tmp_path / "mine"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    assert run.main(["--sample", "build", "--out", str(out)]) == 1
    assert "refusing" in capsys.readouterr().err
    assert (out / "keep.txt").is_file()


def test_build_fails_when_a_featured_cve_is_missing(capsys, monkeypatch):
    monkeypatch.setattr(run, "load_featured", lambda: ["CVE-2099-0001"])
    assert run.main(["--sample", "build"]) == 1
    assert "featured CVE CVE-2099-0001" in capsys.readouterr().err


def test_featured_file_holds_the_approved_cves():
    assert run.load_featured() == ["CVE-2024-6670", "CVE-2020-11023", "CVE-2021-41773"]


@pytest.mark.parametrize("content", ["CVE-2024-6670\nCVE-2024-6670\n", "cve-2024-6670\n",
                                     "CVE-2024-6670 extra\n"])
def test_bad_featured_files_are_rejected(tmp_path, content):
    p = tmp_path / "featured.txt"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        run.load_featured(p)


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


def test_runs_as_a_module(tmp_path):
    result = subprocess.run(  # noqa: S603 - fixed arguments, our own module
        [sys.executable, "-m", "pipeline.run", "--sample", "--out", str(tmp_path / "data"), "all"],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stderr


# --- validate (T07) -------------------------------------------------------------

GOLDEN = Path(__file__).resolve().parent / "golden" / "data"
GOLDEN_DATE = "2026-12-24"


@pytest.fixture
def golden_copy(tmp_path):
    import shutil
    out = tmp_path / "golden" / "data"
    shutil.copytree(GOLDEN, out)
    return out


def _validate(out, cache, *extra):
    return run.main(["--out", str(out), "--cache-dir", str(cache), "--date", GOLDEN_DATE,
                     *extra, "validate"])


def test_validate_passes_on_a_good_build(golden_copy, tmp_path, capsys):
    assert _validate(golden_copy, tmp_path / "cache") == 0
    out = capsys.readouterr().out
    assert "validate: ok" in out and "15 records" in out and "::warning" not in out


def test_validate_fails_on_a_broken_file(golden_copy, tmp_path, capsys):
    (golden_copy / "lists/kev.json.gz").write_bytes(b"{}")
    assert _validate(golden_copy, tmp_path / "cache") == 1
    assert "lists/kev.json.gz: not a gzip file" in capsys.readouterr().err


def test_validate_saves_the_record_count_only_when_it_passes(golden_copy, tmp_path, capsys):
    cache = tmp_path / "cache"
    assert _validate(golden_copy, cache) == 0
    saved = json.loads((cache / "last-count.json").read_text(encoding="utf-8"))
    assert saved == {"records": 15, "updated": GOLDEN_DATE}

    (cache / "last-count.json").write_text('{"records": 100, "updated": "2026-12-23"}',
                                           encoding="utf-8")
    assert _validate(golden_copy, cache) == 1
    assert "lower than the previous run's 100" in capsys.readouterr().err
    assert json.loads((cache / "last-count.json").read_text(encoding="utf-8"))["records"] == 100


def test_validate_without_a_previous_count_says_so(golden_copy, tmp_path, capsys):
    assert _validate(golden_copy, tmp_path / "cache") == 0
    assert "no previous record count" in capsys.readouterr().out


@pytest.mark.parametrize("content", ["not json", '{"records": "many"}', "[]", '{"records": -1}'])
def test_an_unreadable_previous_count_is_skipped_with_a_notice(golden_copy, tmp_path, capsys,
                                                               content):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "last-count.json").write_text(content, encoding="utf-8")
    assert _validate(golden_copy, cache) == 0
    assert "unreadable" in capsys.readouterr().out


def test_validate_checks_the_build_date(golden_copy, tmp_path, capsys):
    assert run.main(["--out", str(golden_copy), "--cache-dir", str(tmp_path / "c"),
                     "--date", "2026-12-25", "validate"]) == 1
    assert "not today" in capsys.readouterr().err


def test_a_large_deploy_warns_as_a_github_annotation_and_passes(golden_copy, tmp_path, capsys,
                                                                monkeypatch):
    from pipeline import validate
    monkeypatch.setattr(validate, "WARN_BYTES", 1000)
    assert _validate(golden_copy, tmp_path / "cache") == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(line.startswith("::warning title=Deploy size::") for line in lines)


def test_a_too_large_deploy_fails_as_a_github_annotation(golden_copy, tmp_path, capsys,
                                                         monkeypatch):
    from pipeline import validate
    monkeypatch.setattr(validate, "WARN_BYTES", 1000)
    monkeypatch.setattr(validate, "FAIL_BYTES", 2000)
    assert _validate(golden_copy, tmp_path / "cache") == 1
    captured = capsys.readouterr()
    assert "::error title=Deploy size::" in captured.out


def test_deploy_size_is_measured_on_the_deploy_dir(golden_copy, tmp_path, capsys, monkeypatch):
    from pipeline import validate
    site = tmp_path / "site"
    site.mkdir()
    (site / "big.bin").write_bytes(b"0" * 5000)
    monkeypatch.setattr(validate, "WARN_BYTES", 4000)
    assert _validate(golden_copy, tmp_path / "cache", "--deploy-dir", str(site)) == 0
    assert "::warning title=Deploy size::" in capsys.readouterr().out


def test_sample_all_validates_and_never_touches_the_count_file(capsys, tmp_path):
    cache = tmp_path / "cache"
    assert run.main(["--sample", "--cache-dir", str(cache), "all"]) == 0
    out = capsys.readouterr().out
    assert "validate: ok" in out
    assert not (cache / "last-count.json").exists()


def test_all_stops_before_validate_when_the_build_fails(capsys, monkeypatch):
    monkeypatch.setattr(run, "build", lambda *a, **k: 1)
    assert run.main(["--sample", "all"]) == 1
    assert "validate" not in capsys.readouterr().out
