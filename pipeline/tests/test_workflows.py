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
