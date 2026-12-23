"""Local CVE List store: baseline zip plus a delta overlay; corrupt input fails loudly."""

import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from pipeline.sources.cvelist import (
    CorruptZipError,
    State,
    Store,
    prepare_baseline,
    read_delta,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cvelist"
BASELINE = FIXTURES / "2026-12-20_all_CVEs_at_midnight.zip.zip"
DELTA_1300 = FIXTURES / "2026-12-20_delta_CVEs_at_1300Z.zip"
DELTA_EOD = FIXTURES / "2026-12-20_delta_CVEs_at_end_of_day.zip"


def installed_store(tmp_path) -> Store:
    store = Store(tmp_path / "cvelist")
    inner = tmp_path / "inner.zip"
    prepare_baseline(BASELINE, inner)
    store.install_baseline(inner)
    return store


def records_by_id(store):
    return {r["cveMetadata"]["cveId"]: r for r in store.iter_records()}


# --- baseline ---------------------------------------------------------------

def test_prepare_baseline_unpacks_the_inner_zip_and_counts_records(tmp_path):
    inner = tmp_path / "inner.zip"
    assert prepare_baseline(BASELINE, inner) == 3
    assert inner.is_file()


def test_installed_baseline_yields_only_cve_records(tmp_path):
    store = installed_store(tmp_path)
    assert store.has_baseline()
    assert sorted(records_by_id(store)) == ["CVE-2020-11023", "CVE-2021-41773", "CVE-2024-6670"]


def test_empty_store_has_no_baseline(tmp_path):
    store = Store(tmp_path / "cvelist")
    assert not store.has_baseline()
    assert list(store.iter_records()) == []


@pytest.mark.parametrize("name", ["truncated.zip", "bad_crc.zip"])
def test_corrupt_baseline_fails_loudly(tmp_path, name):
    with pytest.raises(CorruptZipError, match=name):
        prepare_baseline(FIXTURES / name, tmp_path / "inner.zip")
    assert not (tmp_path / "inner.zip").exists()


def test_baseline_without_inner_zip_fails_loudly(tmp_path):
    with pytest.raises(CorruptZipError, match="inner zip"):
        prepare_baseline(FIXTURES / "baseline_without_inner_zip.zip.zip", tmp_path / "inner.zip")


def test_baseline_whose_inner_zip_is_corrupt_fails_loudly(tmp_path):
    import zipfile

    outer = tmp_path / "outer.zip.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", (FIXTURES / "truncated.zip").read_bytes())
    with pytest.raises(CorruptZipError):
        prepare_baseline(outer, tmp_path / "inner.zip")


def test_baseline_with_no_cve_records_fails_loudly(tmp_path):
    import zipfile

    outer = tmp_path / "outer.zip.zip"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("cves.zip", (FIXTURES / "empty_delta.zip").read_bytes())
    with pytest.raises(CorruptZipError, match="no CVE records"):
        prepare_baseline(outer, tmp_path / "inner.zip")


def test_installing_a_new_baseline_clears_old_deltas(tmp_path):
    store = installed_store(tmp_path)
    store.apply_delta(read_delta(DELTA_EOD))
    inner = tmp_path / "inner2.zip"
    prepare_baseline(BASELINE, inner)
    store.install_baseline(inner)
    assert "CVE-2025-4123" not in records_by_id(store)


# --- deltas -----------------------------------------------------------------

def test_read_delta_returns_records_by_id():
    records = read_delta(DELTA_1300)
    assert sorted(records) == ["CVE-2023-34362", "CVE-2024-6670"]
    assert records["CVE-2024-6670"]["cveMetadata"]["dateUpdated"] == "2026-12-20T12:00:00.000Z"


def test_empty_delta_is_fine():
    assert read_delta(FIXTURES / "empty_delta.zip") == {}


@pytest.mark.parametrize("name", ["truncated.zip", "bad_crc.zip", "bad_json_delta.zip"])
def test_corrupt_delta_fails_loudly(name):
    with pytest.raises(CorruptZipError, match=name):
        read_delta(FIXTURES / name)


def test_not_a_zip_fails_loudly(tmp_path):
    bad = tmp_path / "x.zip"
    bad.write_bytes(b"<html>rate limited</html>")
    with pytest.raises(CorruptZipError, match="x.zip"):
        read_delta(bad)


def test_delta_member_names_cannot_escape_the_store(tmp_path):
    import zipfile

    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("deltaCves/../../CVE-2024-0001.json", "{}")
        z.writestr("deltaCves/notes.txt", "hi")
    assert read_delta(evil) == {"CVE-2024-0001": {}}
    store = installed_store(tmp_path)
    store.apply_delta(read_delta(evil))
    written = [p.name for p in (tmp_path / "cvelist" / "delta").iterdir()]
    assert written == ["CVE-2024-0001.json"]


def test_delta_records_override_baseline_records(tmp_path):
    store = installed_store(tmp_path)
    assert store.apply_delta(read_delta(DELTA_1300)) == 2
    by_id = records_by_id(store)
    assert len(by_id) == 4
    assert by_id["CVE-2024-6670"]["cveMetadata"]["dateUpdated"] == "2026-12-20T12:00:00.000Z"
    assert "CVE-2023-34362" in by_id


def test_each_record_is_yielded_once(tmp_path):
    store = installed_store(tmp_path)
    store.apply_delta(read_delta(DELTA_1300))
    ids = [r["cveMetadata"]["cveId"] for r in store.iter_records()]
    assert len(ids) == len(set(ids)) == 4


def test_applying_the_same_delta_twice_changes_nothing(tmp_path):
    store = installed_store(tmp_path)
    store.apply_delta(read_delta(DELTA_1300))
    once = records_by_id(store)
    store.apply_delta(read_delta(DELTA_1300))
    assert records_by_id(store) == once


# --- state ------------------------------------------------------------------

def test_state_round_trip(tmp_path):
    store = Store(tmp_path / "cvelist")
    assert store.load_state() is None
    s = State(baseline=date(2026, 12, 20), release="cve_2026-12-20_1300Z")
    store.save_state(s)
    assert store.load_state() == s
    raw = json.loads(store.state_path.read_text(encoding="utf-8"))
    assert raw == {"baseline": "2026-12-20", "release": "cve_2026-12-20_1300Z"}


def test_state_file_is_small(tmp_path):
    store = Store(tmp_path / "cvelist")
    store.save_state(State(baseline=date(2026, 12, 20), release="cve_2026-12-20_1300Z"))
    assert store.state_path.stat().st_size < 200


def test_clear_state(tmp_path):
    store = Store(tmp_path / "cvelist")
    store.save_state(State(baseline=date(2026, 12, 20), release="cve_2026-12-20_1300Z"))
    store.clear_state()
    assert store.load_state() is None
    store.clear_state()  # no error when already gone


def test_unreadable_state_is_treated_as_no_state(tmp_path):
    store = Store(tmp_path / "cvelist")
    store.state_path.parent.mkdir(parents=True)
    store.state_path.write_text("{broken", encoding="utf-8")
    assert store.load_state() is None


def test_store_survives_being_copied(tmp_path):
    """CI restores the store from the Actions cache into a fresh directory."""
    store = installed_store(tmp_path)
    store.apply_delta(read_delta(DELTA_1300))
    copied = Store(shutil.copytree(store.root, tmp_path / "restored"))
    assert records_by_id(copied) == records_by_id(store)
