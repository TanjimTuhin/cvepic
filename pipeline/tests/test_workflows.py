"""GitHub Actions workflows follow the security rules in CLAUDE.md."""

import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

WORKFLOWS = sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def _uses_values(node):
    """Yield every `uses:` value anywhere in a parsed workflow."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            else:
                yield from _uses_values(value)
    elif isinstance(node, list):
        for item in node:
            yield from _uses_values(item)


def _load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_at_least_one_workflow_exists():
    assert WORKFLOWS, "expected workflows in .github/workflows"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_sha(path):
    uses = list(_uses_values(_load(path)))
    assert uses, f"{path.name} uses no actions"
    for value in uses:
        if value.startswith("./"):
            continue  # local action in this repo
        assert SHA_PIN.match(value), f"{path.name}: not pinned to a SHA: {value}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_sets_top_level_permissions(path):
    assert "permissions" in _load(path), f"{path.name} must set top-level permissions"


def test_sha_pin_pattern_rejects_tags():
    assert not SHA_PIN.match("actions/checkout@v4")
    assert not SHA_PIN.match("actions/checkout@main")
    assert SHA_PIN.match("actions/checkout@" + "a" * 40)


# --- daily data workflow (T07) ------------------------------------------------

DAILY = WORKFLOW_DIR / "daily-data.yml"


def _daily():
    return _load(DAILY)


def _triggers(workflow):
    return workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare `on` as true


def _steps(workflow):
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def _step_using(workflow, action):
    found = [s for s in _steps(workflow) if s.get("uses", "").startswith(f"{action}@")]
    assert len(found) == 1, f"expected one {action} step"
    return found[0]


def test_daily_workflow_runs_around_03_utc_and_by_hand():
    triggers = _triggers(_daily())
    crons = [entry["cron"] for entry in triggers["schedule"]]
    assert crons == ["17 3 * * *"]  # 03:17 UTC: off the busy top of the hour
    assert "workflow_dispatch" in triggers
    assert set(triggers) == {"schedule", "workflow_dispatch"}


def test_daily_workflow_has_read_only_permissions_and_no_secrets():
    workflow = _daily()
    assert workflow["permissions"] == {"contents": "read"}
    for job in workflow["jobs"].values():
        assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}
    text = DAILY.read_text(encoding="utf-8")
    assert "secrets." not in text and "GITHUB_TOKEN" not in text and "github.token" not in text


def test_daily_workflow_never_overlaps_itself_and_has_a_timeout():
    workflow = _daily()
    assert workflow["concurrency"]["cancel-in-progress"] is False
    for job in workflow["jobs"].values():
        assert 0 < job["timeout-minutes"] <= 120


def test_daily_workflow_restores_and_saves_the_fetch_cache_every_run():
    cache = _step_using(_daily(), "actions/cache")["with"]
    assert cache["path"] == ".cache"
    assert "github.run_id" in cache["key"]  # a new key each run, so the updated store is saved
    assert cache["key"].startswith(cache["restore-keys"].strip())


def test_daily_workflow_runs_the_whole_pipeline_and_uploads_the_data():
    workflow = _daily()
    runs = [s.get("run", "") for s in _steps(workflow)]
    assert any(r.strip() == "python -m pipeline.run all" for r in runs)
    upload = _step_using(workflow, "actions/upload-artifact")["with"]
    assert upload["path"] == "build/data"
    assert 1 <= upload["retention-days"] <= 7
    checkout = _step_using(workflow, "actions/checkout")["with"]
    assert checkout["persist-credentials"] is False
