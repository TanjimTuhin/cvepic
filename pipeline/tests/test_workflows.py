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


# --- deploy workflow (T25) ------------------------------------------------------

DEPLOY = WORKFLOW_DIR / "deploy.yml"
DEPLOY_GATE = "vars.CVEPIC_DEPLOY == 'true'"


def _deploy():
    return _load(DEPLOY)


def _job_steps(job):
    return job.get("steps", [])


def _job_step_using(job, action):
    found = [s for s in _job_steps(job) if s.get("uses", "").startswith(f"{action}@")]
    assert len(found) == 1, f"expected one {action} step"
    return found[0]


def test_deploy_workflow_runs_on_push_to_main_after_daily_data_and_by_hand():
    triggers = _triggers(_deploy())
    assert set(triggers) == {"push", "workflow_run", "workflow_dispatch"}
    assert triggers["push"]["branches"] == ["main"]
    run = triggers["workflow_run"]
    assert run["workflows"] == [_daily()["name"]]  # must match the Daily data workflow's name
    assert run["types"] == ["completed"]
    assert run["branches"] == ["main"]


def test_deploy_build_job_skips_a_failed_or_foreign_daily_data_run():
    build = _deploy()["jobs"]["build"]
    condition = " ".join(build["if"].split())
    assert "github.event_name != 'workflow_run'" in condition
    assert "github.event.workflow_run.conclusion == 'success'" in condition
    # Daily data runs only by schedule or by hand (never for a pull request).
    assert "github.event.workflow_run.event == 'schedule'" in condition
    assert "github.event.workflow_run.event == 'workflow_dispatch'" in condition


def test_deploy_workflow_grants_nothing_by_default_and_least_privilege_per_job():
    workflow = _deploy()
    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert set(jobs) == {"build", "deploy"}
    assert jobs["build"]["permissions"] == {"contents": "read", "actions": "read"}
    assert jobs["deploy"]["permissions"] == {"pages": "write", "id-token": "write"}
    text = DEPLOY.read_text(encoding="utf-8")
    assert "secrets." not in text and "GITHUB_TOKEN" not in text


def test_only_the_gated_deploy_job_can_write_pages_in_any_workflow():
    for path in WORKFLOWS:
        workflow = _load(path)
        assert "pages" not in workflow["permissions"] and "id-token" not in workflow["permissions"]
        for name, job in workflow["jobs"].items():
            perms = job.get("permissions", {})
            if "pages" in perms or "id-token" in perms:
                assert (path, name) == (DEPLOY, "deploy"), f"{path.name}:{name} may not deploy"


def test_deploy_job_is_gated_by_the_owner_variable_and_uses_the_pages_environment():
    deploy = _deploy()["jobs"]["deploy"]
    assert deploy["needs"] == "build"
    assert " ".join(deploy["if"].split()) == DEPLOY_GATE  # unset variable = no deploy
    assert deploy["environment"]["name"] == "github-pages"
    assert deploy["environment"]["url"] == "${{ steps.deployment.outputs.page_url }}"
    assert [s["uses"].split("@")[0] for s in _job_steps(deploy)] == ["actions/deploy-pages"]
    assert 0 < deploy["timeout-minutes"] <= 30


def test_deploy_workflow_never_cancels_a_running_deploy():
    concurrency = _deploy()["concurrency"]
    assert concurrency["group"] == "pages"
    assert concurrency["cancel-in-progress"] is False


def test_deploy_build_job_builds_the_site_with_the_days_data_and_checks_it():
    build = _deploy()["jobs"]["build"]
    assert 0 < build["timeout-minutes"] <= 120
    assert _job_step_using(build, "actions/checkout")["with"]["persist-credentials"] is False
    download = _job_step_using(build, "actions/download-artifact")["with"]
    assert download["name"] == "data"
    assert download["path"] == "build/data"
    assert "steps." in download["run-id"]
    assert download["github-token"] == "${{ github.token }}"
    site = [s for s in _job_steps(build) if s.get("run", "").strip() == "npm run build"]
    assert len(site) == 1
    env = site[0]["env"]
    assert env["CVEPIC_DATA_DIR"] == "../build/data"
    assert "CVEPIC_BASE" in env
    runs = "\n".join(s.get("run", "") for s in _job_steps(build))
    assert "--deploy-dir site/dist" in runs and "pipeline.run" in runs and " validate" in runs
    upload = _job_step_using(build, "actions/upload-pages-artifact")["with"]
    assert upload["path"] == "site/dist"
    assert upload["include-hidden-files"] is True  # ships .well-known/security.txt


def test_deploy_build_job_never_deploys_and_never_writes():
    build = _deploy()["jobs"]["build"]
    uses = [s.get("uses", "").split("@")[0] for s in _job_steps(build)]
    assert "actions/deploy-pages" not in uses
    assert not any(u.startswith("actions/cache") and not u.endswith("/restore") for u in uses)
