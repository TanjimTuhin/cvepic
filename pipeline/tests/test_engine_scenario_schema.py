"""T15: the lab scenario JSON Schema (engines/core/scenario.schema.json, DESIGN 8.1).

The same fixtures are checked by the TypeScript validator (site/tests/engines/scenario.test.ts),
so the schema and the runtime validator agree on what a scenario is.
"""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ENGINES = Path(__file__).resolve().parents[2] / "engines"
CORE = ENGINES / "core"
SCHEMA = json.loads((CORE / "scenario.schema.json").read_text(encoding="utf-8"))
INVALID = sorted((CORE / "fixtures" / "invalid").glob("*.json"))


def test_schema_is_valid_draft_2020_12():
    Draft202012Validator.check_schema(SCHEMA)


def test_toy_scenario_is_valid():
    toy = json.loads((CORE / "fixtures" / "toy-scenario.json").read_text(encoding="utf-8"))
    Draft202012Validator(SCHEMA).validate(toy)


ENGINE_SCENARIOS = sorted(ENGINES.glob("*/scenario.json"))


def test_engine_scenarios_exist():
    names = [p.parent.name for p in ENGINE_SCENARIOS]
    assert "sqli" in names
    assert "xss" in names
    assert "traversal" in names


@pytest.mark.parametrize("path", ENGINE_SCENARIOS, ids=lambda p: p.parent.name)
def test_engine_default_scenario_is_valid(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator(SCHEMA).validate(doc)
    assert doc["engine"] == path.parent.name


def test_there_are_invalid_fixtures():
    assert len(INVALID) >= 10


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.stem)
def test_invalid_fixture_is_rejected(path):
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert not Draft202012Validator(SCHEMA).is_valid(doc)
