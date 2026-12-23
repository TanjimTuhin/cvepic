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


def _fake_github(release_files):
    from pipeline.tests.test_cvelist_fetch import FakeGitHub

    return FakeGitHub("cve_2026-12-20_1300Z", {"cve_2026-12-20_1300Z": release_files})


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
