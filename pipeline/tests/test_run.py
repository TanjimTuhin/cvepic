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


def test_fetch_without_sample_fails_clearly(capsys):
    assert run.main(["fetch"]) != 0
    assert "T03" in capsys.readouterr().err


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
