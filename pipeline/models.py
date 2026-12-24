"""Typed shape of a CVEpiC record. Must match pipeline/schema/cve.schema.json (tested)."""

from __future__ import annotations

from typing import Literal, TypedDict

SCHEMA_VERSION = 1

State = Literal["PUBLISHED", "REJECTED"]
Severity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CvssSource = Literal["cna", "adp"]
EngineSource = Literal["cwe", "cwe-parent", "inferred"]
CweSource = Literal["cna", "adp"]


class Cvss(TypedDict):
    score: float
    severity: Severity
    vector: str | None
    source: CvssSource


class Affected(TypedDict):
    vendor: str | None  # display name (most common spelling); None = no vendor named
    vendorSlug: str | None  # stable URL-safe id for vendor pages; None exactly when vendor is
    product: str | None  # None = no product named (placeholder such as n/a)
    productSlug: str | None  # None exactly when product is
    versions: str


class Kev(TypedDict):
    added: str  # YYYY-MM-DD
    due: str  # YYYY-MM-DD


class Epss(TypedDict):
    score: float  # 0..1
    percentile: float  # 0..1


class CveRecord(TypedDict):
    schemaVersion: int
    id: str
    title: str
    description: str
    published: str  # YYYY-MM-DD, or "" when unknown (REJECTED)
    updated: str
    state: State
    cvss: Cvss | None  # None → the site shows "Not scored"
    cwe: list[str]  # the CNA's CWEs; if the CNA gives none, the ADP (CISA) CWEs
    cweSource: CweSource | None  # None exactly when cwe is empty
    affected: list[Affected]
    kev: Kev | None
    epss: Epss | None
    engine: str | None
    engineSource: EngineSource | None  # None exactly when engine is None
    featured: bool
    references: list[str]  # https:// only (http:// sources are rewritten to https://)
