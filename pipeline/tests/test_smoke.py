"""Repository layout matches the one described in CLAUDE.md."""

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_DIRS = [
    "pipeline",
    "pipeline/sources",
    "pipeline/tests",
    "pipeline/tests/fixtures",
    "engines",
    "engines/core",
    "engines/sqli",
    "engines/xss",
    "engines/traversal",
    "engines/analyst",
    "content",
    "content/fundamentals",
    "content/concepts",
    "content/featured",
    "content/templates",
    "content/paths",
    "content/glossary",
    "content/i18n",
    "site",
    "docs",
    ".github/workflows",
]

EXPECTED_FILES = [
    "README.md",
    "LICENSE",
    "content/LICENSE",
    ".gitignore",
    ".editorconfig",
    "pyproject.toml",
    "CLAUDE.md",
    "docs/PLAN.md",
    ".github/workflows/ci.yml",
]


@pytest.mark.parametrize("rel", EXPECTED_DIRS)
def test_expected_directory_exists(rel):
    assert (REPO_ROOT / rel).is_dir(), f"missing directory: {rel}"


@pytest.mark.parametrize("rel", EXPECTED_FILES)
def test_expected_file_exists(rel):
    assert (REPO_ROOT / rel).is_file(), f"missing file: {rel}"


def test_gitignore_excludes_generated_data_and_secrets():
    lines = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    }
    for pattern in ["/data", "/site/dist", ".env"]:
        assert pattern in lines, f".gitignore must contain {pattern}"


def test_readme_attributes_all_data_sources_and_trademark():
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for source in ["CVE List V5", "CISA", "EPSS", "CWE"]:
        assert source in text, f"README must attribute {source}"
    assert "CVE is a registered trademark of The MITRE Corporation." in text
