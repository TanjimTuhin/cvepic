"""pipeline/models.py stays in step with the JSON Schema."""

import json
from pathlib import Path
from typing import get_type_hints

from pipeline import models

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schema" / "cve.schema.json").read_text(encoding="utf-8")
)


def _props(node):
    return set(node["properties"])


def _resolve(node):
    """Return the object branch of a schema node (handles $ref and nullable anyOf)."""
    if "$ref" in node:
        return SCHEMA["$defs"][node["$ref"].rsplit("/", 1)[-1]]
    for option in node.get("anyOf", []):
        resolved = _resolve(option)
        if resolved.get("type") == "object":
            return resolved
    return node


def test_record_fields_match_schema():
    assert set(get_type_hints(models.CveRecord)) == _props(SCHEMA)


def test_record_fields_are_all_required_in_schema():
    assert set(SCHEMA["required"]) == _props(SCHEMA)


def test_nested_types_match_schema():
    pairs = {
        "cvss": models.Cvss,
        "kev": models.Kev,
        "epss": models.Epss,
    }
    for field, typed in pairs.items():
        assert set(get_type_hints(typed)) == _props(_resolve(SCHEMA["properties"][field])), field
    affected_item = _resolve(SCHEMA["properties"]["affected"]["items"])
    assert set(get_type_hints(models.Affected)) == _props(affected_item)


def test_schema_version_constant_matches_schema():
    assert SCHEMA["properties"]["schemaVersion"]["const"] == models.SCHEMA_VERSION == 1
