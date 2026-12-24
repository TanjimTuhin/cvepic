"""Release tags and the pure update planner for CVE List V5."""

import json
from datetime import date
from pathlib import Path

import pytest

from pipeline.sources.cvelist import (
    Release,
    State,
    Step,
    find_asset,
    parse_tag,
    pick_baseline_release,
    plan_updates,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cvelist"


def rel(tag):
    return parse_tag(tag)


def state(baseline, release):
    return State(baseline=date.fromisoformat(baseline), release=release)


# --- tags -------------------------------------------------------------------

def test_parse_hourly_tag():
    r = parse_tag("cve_2026-12-23_1700Z")
    assert r == Release(tag="cve_2026-12-23_1700Z", day=date(2026, 12, 23), hour="1700")
    assert not r.is_end_of_day


def test_parse_end_of_day_tag():
    r = parse_tag("cve_2026-12-22_at_end_of_day")
    assert r.day == date(2026, 12, 22) and r.hour is None and r.is_end_of_day


def test_end_of_day_tag_for_a_day():
    assert Release.end_of_day(date(2026, 1, 5)).tag == "cve_2026-01-05_at_end_of_day"


@pytest.mark.parametrize("tag", [
    "", "v1.0", "cve_2026-12-23", "cve_2026-12-23_17Z", "cve_2026-13-40_1700Z",
    "cve_2026-12-23_1700Z/../x", " cve_2026-12-23_1700Z",
])
def test_unknown_tags_fail_clearly(tag):
    with pytest.raises(ValueError, match="release tag"):
        parse_tag(tag)


def test_find_assets_in_a_recorded_real_release():
    release = json.loads((FIXTURES / "release_real_1700Z.json").read_text(encoding="utf-8"))
    assert find_asset(release, "baseline")["name"] == "2026-12-23_all_CVEs_at_midnight.zip.zip"
    assert find_asset(release, "delta")["name"] == "2026-12-23_delta_CVEs_at_1700Z.zip"


def test_missing_asset_fails_clearly():
    release = {"tag_name": "cve_2026-12-22_at_end_of_day", "assets": [
        {"name": "2026-12-22_delta_CVEs_at_end_of_day.zip", "size": 1,
         "browser_download_url": "https://github.com/x"}]}
    with pytest.raises(ValueError, match="baseline.*cve_2026-12-22_at_end_of_day"):
        find_asset(release, "baseline")


# --- planner ----------------------------------------------------------------

LATEST = "cve_2026-12-23_1700Z"
FULL = [Step("baseline", LATEST), Step("delta", LATEST)]


def test_first_run_downloads_baseline_then_delta():
    assert plan_updates(None, rel(LATEST), have_store=False) == FULL


def test_same_release_downloads_nothing():
    s = state("2026-12-23", LATEST)
    assert plan_updates(s, rel(LATEST), have_store=True) == []


def test_state_without_store_starts_over():
    s = state("2026-12-23", LATEST)
    assert plan_updates(s, rel(LATEST), have_store=False) == FULL


def test_newer_hour_same_day_downloads_only_its_delta():
    s = state("2026-12-23", "cve_2026-12-23_1300Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == [Step("delta", LATEST)]


def test_next_day_applies_end_of_day_then_todays_delta():
    s = state("2026-12-20", "cve_2026-12-22_2100Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == [
        Step("delta", "cve_2026-12-22_at_end_of_day"),
        Step("delta", LATEST),
    ]


def test_several_missed_days_apply_each_end_of_day_in_order():
    s = state("2026-12-18", "cve_2026-12-19_0400Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == [
        Step("delta", "cve_2026-12-19_at_end_of_day"),
        Step("delta", "cve_2026-12-20_at_end_of_day"),
        Step("delta", "cve_2026-12-21_at_end_of_day"),
        Step("delta", "cve_2026-12-22_at_end_of_day"),
        Step("delta", LATEST),
    ]


def test_after_an_end_of_day_release_that_day_is_not_repeated():
    s = state("2026-12-20", "cve_2026-12-21_at_end_of_day")
    assert plan_updates(s, rel(LATEST), have_store=True) == [
        Step("delta", "cve_2026-12-22_at_end_of_day"),
        Step("delta", LATEST),
    ]


def test_latest_is_end_of_day_of_the_same_day():
    s = state("2026-12-22", "cve_2026-12-22_2300Z")
    latest = "cve_2026-12-22_at_end_of_day"
    assert plan_updates(s, rel(latest), have_store=True) == [Step("delta", latest)]


def test_gap_of_seven_days_is_still_incremental():
    s = state("2026-12-16", "cve_2026-12-16_1200Z")
    steps = plan_updates(s, rel(LATEST), have_store=True)
    assert Step("baseline", LATEST) not in steps
    assert len(steps) == 8


def test_gap_over_seven_days_starts_over():
    s = state("2026-12-15", "cve_2026-12-15_1200Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == FULL


def test_baseline_older_than_thirty_days_starts_over():
    s = state("2026-11-22", "cve_2026-12-23_1300Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == FULL


def test_baseline_thirty_days_old_is_kept():
    s = state("2026-11-23", "cve_2026-12-23_1300Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == [Step("delta", LATEST)]


def test_latest_older_than_state_starts_over():
    s = state("2026-12-23", "cve_2026-12-24_0100Z")
    assert plan_updates(s, rel(LATEST), have_store=True) == FULL


def test_limits_are_configurable():
    s = state("2026-12-20", "cve_2026-12-21_1200Z")
    assert plan_updates(s, rel(LATEST), have_store=True, max_gap_days=1) == FULL
    assert plan_updates(s, rel(LATEST), have_store=True, max_baseline_age_days=2) == FULL


# --- baseline fallback (T07) ------------------------------------------------

def listed(tag, baseline=True):
    day = tag[4:14]
    assets = [{"name": f"{day}_delta_CVEs_at_x.zip", "size": 1,
               "browser_download_url": f"https://example.invalid/{tag}/d.zip"}]
    if baseline:
        assets.append({"name": f"{day}_all_CVEs_at_midnight.zip.zip", "size": 1,
                       "browser_download_url": f"https://example.invalid/{tag}/b.zip"})
    return {"tag_name": tag, "assets": assets}


def test_pick_baseline_release_takes_the_newest_with_a_baseline():
    listing = [listed("cve_2026-12-21_at_end_of_day", baseline=False),
               listed("cve_2026-12-21_0100Z"), listed("cve_2026-12-21_2300Z"),
               listed("cve_2026-12-20_2300Z")]
    picked = pick_baseline_release(listing, rel("cve_2026-12-21_at_end_of_day"))
    assert picked.tag == "cve_2026-12-21_2300Z"


def test_pick_baseline_release_ignores_releases_newer_than_latest_and_odd_tags():
    listing = [{"tag_name": "v1.0", "assets": []}, listed("cve_2026-12-22_0100Z"),
               listed("cve_2026-12-20_1300Z")]
    picked = pick_baseline_release(listing, rel("cve_2026-12-21_at_end_of_day"))
    assert picked.tag == "cve_2026-12-20_1300Z"


def test_pick_baseline_release_refuses_one_older_than_the_gap_limit():
    listing = [listed("cve_2026-12-01_1300Z")]
    with pytest.raises(ValueError, match="no release with a baseline"):
        pick_baseline_release(listing, rel("cve_2026-12-21_at_end_of_day"))


@pytest.mark.parametrize("listing", [None, {}, [1], [{"tag_name": 5}]])
def test_pick_baseline_release_rejects_a_malformed_list(listing):
    with pytest.raises(ValueError, match="malformed release list"):
        pick_baseline_release(listing, rel("cve_2026-12-21_at_end_of_day"))
