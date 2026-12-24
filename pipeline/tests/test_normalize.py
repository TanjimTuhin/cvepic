"""Normalise one CVE JSON 5 record + KEV + EPSS into a CVEpiC record (DESIGN §6, §16)."""

import copy
import json
import re
from pathlib import Path

import jsonschema
import pytest

from pipeline.normalize import normalize
from pipeline.sources.epss import parse_epss
from pipeline.sources.kev import parse_kev
from pipeline.vendors import VendorNames, count_vendor_spellings

TESTS = Path(__file__).resolve().parent
CVES = TESTS / "fixtures" / "cves"
FEEDS = TESTS / "fixtures" / "feeds"
SCHEMA = json.loads((TESTS.parent / "schema" / "cve.schema.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
KEV = parse_kev(FEEDS / "kev.json").records
EPSS = parse_epss(FEEDS / "epss.csv.gz").records
RAW = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(CVES.glob("CVE-*.json"))}
TAG = re.compile(r"<[a-zA-Z/!?]")
# Display names are chosen over the whole data set, as the build does.
VENDORS = VendorNames.from_counts(count_vendor_spellings(RAW.values()))


def norm(cve_id):
    return normalize(RAW[cve_id], KEV, EPSS, VENDORS)


def base(**cna):
    """A minimal PUBLISHED record; keyword arguments go into the CNA container."""
    return {
        "dataType": "CVE_RECORD",
        "cveMetadata": {
            "cveId": "CVE-2099-0001", "state": "PUBLISHED",
            "datePublished": "2099-01-02T03:04:05.000Z", "dateUpdated": "2099-02-03T00:00:00Z",
        },
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Something."}], **cna}},
    }


def with_adp(record, *adps):
    record = copy.deepcopy(record)
    record["containers"]["adp"] = list(adps)
    return record


def metric(version, score, severity=None, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    body = {"baseScore": score, "vectorString": vector}
    if severity:
        body["baseSeverity"] = severity
    return {f"cvssV{version}": body}


def problem(*cwe_ids):
    return [{"descriptions": [{"lang": "en", "type": "CWE", "cweId": c} for c in cwe_ids]}]


# --- acceptance: every fixture produces a schema-valid record ---------------

@pytest.mark.parametrize("cve_id", sorted(RAW))
def test_every_fixture_produces_a_record_that_passes_the_schema(cve_id):
    record = norm(cve_id)
    errors = [e.message for e in VALIDATOR.iter_errors(record)]
    assert not errors, errors
    assert record["id"] == cve_id and record["schemaVersion"] == 1


@pytest.mark.parametrize("cve_id", sorted(RAW))
def test_no_text_field_contains_markup(cve_id):
    record = norm(cve_id)
    texts = [record["title"], record["description"]] + [
        v for a in record["affected"] for v in a.values() if v is not None
    ]
    for text in texts:
        assert not TAG.search(text), text


# --- acceptance: HTML/script in a description comes out as plain text -------

def test_script_in_a_description_comes_out_as_plain_text():
    raw = base(descriptions=[{"lang": "en", "value":
        'Stored XSS via <script>alert(document.cookie)</script> and <img src=x onerror=alert(1)> '
        "in the <code>name</code> field."}])
    record = normalize(raw, {}, {})
    assert record["description"] == (
        "Stored XSS via ‹script›alert(document.cookie)‹/script› and ‹img› in the name field."
    )
    assert not TAG.search(record["title"] + record["description"])


def test_real_html_fixtures():
    assert "passing HTML containing ‹option› elements" in norm("CVE-2020-11023")["description"]
    assert norm("CVE-2022-38476")["description"].startswith(
        "A data race could occur in the PK11_ChangePW function"
    )
    assert "Firefox ESR < 102.2" in norm("CVE-2022-38476")["description"]  # a comparison is kept


def test_supporting_media_html_is_not_used():
    raw = base(descriptions=[{"lang": "en", "value": "Plain value.", "supportingMedia": [
        {"type": "text/html", "base64": False, "value": "<p>HTML <script>x</script></p>"}]}])
    assert normalize(raw, {}, {})["description"] == "Plain value."


def test_non_breaking_space_is_collapsed():
    assert "2024.0.0, a SQL Injection" in norm("CVE-2024-6670")["description"]


# --- acceptance: two vendor spellings map to one vendor ---------------------

def test_two_vendor_spellings_in_fixtures_map_to_one_vendor():
    a = norm("CVE-2018-0845")["affected"][0]["vendor"]  # "Microsoft Corporation"
    b = norm("CVE-2024-38204")["affected"][0]["vendor"]  # "Microsoft"
    # one record each: the tie goes to the alphabetically first spelling
    assert a == b == "Microsoft"
    slugs = {norm(c)["affected"][0]["vendorSlug"] for c in ("CVE-2018-0845", "CVE-2024-38204")}
    assert slugs == {"microsoft"}


def test_vendor_display_name_without_a_data_set_is_the_records_own_spelling():
    record = normalize(RAW["CVE-2018-0845"], KEV, EPSS)
    assert record["affected"][0]["vendor"] == "Microsoft Corporation"


def test_vendor_and_product_display_names_and_slugs():
    assert norm("CVE-2024-6670")["affected"] == [
        {"vendor": "Progress Software Corporation", "vendorSlug": "progresssoftware",
         "product": "WhatsUp Gold", "productSlug": "whatsupgold",
         "versions": "2023.1.0 to before 2024.0.0"},
    ]


# --- acceptance: exploit references dropped, official kept ------------------

def test_exploit_reference_and_denylisted_host_are_dropped():
    record = norm("CVE-2019-5418")
    assert not any("exploit-db.com" in u for u in record["references"])
    assert not any("packetstorm" in u for r in RAW for u in norm(r)["references"])


def test_official_advisory_is_kept_and_only_https_remains():
    record = norm("CVE-2020-11023")
    assert "https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6" in (
        record["references"]
    )
    assert all(u.startswith("https://") for r in RAW for u in norm(r)["references"])


@pytest.mark.parametrize(("cve_id", "kept", "total"), [
    # owner decision after T05: http:// rewritten to https://, then de-duplicated.
    # Counted independently: 11023 drops 64 duplicates + 2 Packet Storm links (was 63 kept);
    # 41773 drops 25 duplicates + 8 Packet Storm links (was 13 kept).
    # T05b drops one more for 11023: a github.com/github/advisory-database/blob/... link
    # (blob/ is dropped; the same GHSA stays linked as jquery/jquery/security/advisories/...).
    ("CVE-2020-11023", 65, 132),
    ("CVE-2021-41773", 26, 59),
])
def test_reference_counts_after_http_rewrite(cve_id, kept, total):
    raw = RAW[cve_id]["containers"]
    all_refs = [r for c in [raw["cna"], *raw.get("adp", [])] for r in c.get("references", [])]
    assert len(all_refs) == total
    assert len(norm(cve_id)["references"]) == kept


def test_http_references_in_fixtures_are_kept_as_https():
    raw = RAW["CVE-2021-41773"]["containers"]["cna"]["references"]
    http = [r["url"] for r in raw if r["url"].startswith("http://")]
    assert http, "fixture has http:// references"
    kept = norm("CVE-2021-41773")["references"]
    for url in http:
        if "packetstorm" not in url:
            assert "https://" + url.removeprefix("http://") in kept


def test_adp_references_are_merged_without_duplicates():
    raw = with_adp(
        base(references=[{"url": "https://a.example/1"}]),
        {"references": [{"url": "https://a.example/1"}, {"url": "https://b.example/2"}]},
    )
    assert normalize(raw, {}, {})["references"] == ["https://a.example/1", "https://b.example/2"]


# --- acceptance: CVSS selection ---------------------------------------------

def test_no_cna_or_adp_score_gives_null():
    assert norm("CVE-2022-38334")["cvss"] is None
    assert normalize(base(), {}, {})["cvss"] is None


def test_adp_only_score_is_labelled_adp():
    assert norm("CVE-2023-34362")["cvss"] == {
        "score": 9.8, "severity": "CRITICAL",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "adp",
    }


def test_cna_score_wins_over_adp():
    raw = with_adp(base(metrics=[metric("3_1", 6.1, "MEDIUM")]),
                   {"metrics": [metric("3_1", 9.8, "CRITICAL")]})
    cvss = normalize(raw, {}, {})["cvss"]
    assert cvss["source"] == "cna" and cvss["score"] == 6.1
    assert norm("CVE-2024-6670")["cvss"]["source"] == "cna"


def test_newest_cvss_version_in_the_container_wins():
    raw = base(metrics=[
        metric("3_1", 7.5, "HIGH"),
        metric("4_0", 8.7, "HIGH",
               vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),
        metric("2_0", 5.0, vector="AV:N/AC:L/Au:N/C:P/I:N/A:N"),
    ])
    cvss = normalize(raw, {}, {})["cvss"]
    assert cvss["score"] == 8.7 and cvss["vector"].startswith("CVSS:4.0/")


@pytest.mark.parametrize(("version", "score", "expected"), [
    ("3_1", 0.0, "NONE"), ("3_1", 3.9, "LOW"), ("3_1", 4.0, "MEDIUM"), ("3_1", 7.0, "HIGH"),
    ("3_1", 9.0, "CRITICAL"), ("4_0", 10.0, "CRITICAL"), ("3_0", 6.9, "MEDIUM"),
    ("2_0", 3.9, "LOW"), ("2_0", 4.0, "MEDIUM"), ("2_0", 7.0, "HIGH"), ("2_0", 10.0, "HIGH"),
])
def test_missing_severity_is_computed_from_the_score(version, score, expected):
    raw = base(metrics=[metric(version, score)])
    assert normalize(raw, {}, {})["cvss"]["severity"] == expected


@pytest.mark.parametrize("bad", [None, "9.8", -1, 10.5, True, float("nan")])
def test_invalid_scores_are_ignored(bad):
    raw = with_adp(base(metrics=[metric("3_1", bad, "HIGH")]),
                   {"metrics": [metric("3_1", 5.0, "MEDIUM")]})
    assert normalize(raw, {}, {})["cvss"] == {
        "score": 5.0, "severity": "MEDIUM",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "adp",
    }


@pytest.mark.parametrize("vector", [None, 42, "", "<script>", "CVSS:3.1/AV:N <b>"])
def test_odd_vectors_become_null(vector):
    raw = base(metrics=[metric("3_1", 5.0, "MEDIUM", vector=vector)])
    assert normalize(raw, {}, {})["cvss"]["vector"] is None


def test_unknown_severity_text_is_recomputed():
    raw = base(metrics=[metric("3_1", 9.1, "Severe!")])
    assert normalize(raw, {}, {})["cvss"]["severity"] == "CRITICAL"


# --- acceptance: CWE sources ------------------------------------------------

def test_cna_cwes_win_over_adp_cwes():
    raw = with_adp(base(problemTypes=problem("CWE-79")), {"problemTypes": problem("CWE-89")})
    record = normalize(raw, {}, {})
    assert record["cwe"] == ["CWE-79"] and record["cweSource"] == "cna"
    assert norm("CVE-2025-4123")["cwe"] == ["CWE-79", "CWE-601"]
    assert norm("CVE-2025-4123")["cweSource"] == "cna"


def test_moveit_gets_cisa_cwe_89():
    record = norm("CVE-2023-34362")
    assert record["cwe"] == ["CWE-89"] and record["cweSource"] == "adp"


def test_no_cwe_anywhere_gives_empty_list_and_null_source():
    record = norm("CVE-2022-38334")
    assert record["cwe"] == [] and record["cweSource"] is None


def test_placeholder_and_malformed_cwe_ids_are_ignored():
    raw = base(problemTypes=problem("NVD-CWE-noinfo", "NVD-CWE-Other", "CWE-", "cwe-79",
                                    " CWE-89 ", "CWE-89", "CWE-20<b>"))
    record = normalize(raw, {}, {})
    assert record["cwe"] == ["CWE-89"] and record["cweSource"] == "cna"


def test_placeholder_only_cna_falls_back_to_adp():
    raw = with_adp(base(problemTypes=problem("NVD-CWE-noinfo")),
                   {"problemTypes": problem("CWE-22")})
    record = normalize(raw, {}, {})
    assert record["cwe"] == ["CWE-22"] and record["cweSource"] == "adp"


# --- KEV, EPSS, dates, title ------------------------------------------------

def test_kev_and_epss_are_merged():
    record = norm("CVE-2021-41773")
    assert record["kev"] == {"added": "2021-11-03", "due": "2021-11-17"}
    assert record["epss"] == {"score": 0.99992, "percentile": 0.99985}


def test_not_in_kev_or_epss_gives_null():
    record = normalize(base(), {}, {})
    assert record["kev"] is None and record["epss"] is None
    assert norm("CVE-2022-38476")["kev"] is None


def test_dates_are_trimmed_to_the_day():
    record = norm("CVE-2024-6670")
    assert record["published"] == "2024-08-29" and record["updated"] == "2025-10-21"


@pytest.mark.parametrize("value", [None, "", "yesterday", "2024-13-45T00:00:00Z", 20240101])
def test_bad_dates_become_empty(value):
    raw = base()
    raw["cveMetadata"]["dateUpdated"] = value
    assert normalize(raw, {}, {})["updated"] == ""


def test_title_from_cna_else_first_sentence():
    assert norm("CVE-2020-11023")["title"] == "Potential XSS vulnerability in jQuery"
    assert norm("CVE-2023-34362")["title"].startswith("In Progress MOVEit Transfer")
    assert len(norm("CVE-2022-39044")["title"]) <= 120


def test_english_description_is_preferred():
    raw = base(descriptions=[{"lang": "de", "value": "Deutsch."},
                             {"lang": "en-US", "value": "English."}])
    assert normalize(raw, {}, {})["description"] == "English."


def test_engine_and_featured_are_left_for_t06():
    record = norm("CVE-2024-6670")
    assert record["engine"] is None and record["engineSource"] is None
    assert record["featured"] is False


# --- affected versions ------------------------------------------------------

@pytest.mark.parametrize(("versions", "expected"), [
    ([{"version": "2023.1.0", "status": "affected", "lessThan": "2024.0.0"}],
     "2023.1.0 to before 2024.0.0"),
    ([{"version": "0", "status": "affected", "lessThan": "3.5.0"}], "before 3.5.0"),
    ([{"version": "unspecified", "status": "affected", "lessThan": "102.2"}], "before 102.2"),
    ([{"version": "*", "status": "affected", "lessThanOrEqual": "2.14.1"}], "up to 2.14.1"),
    ([{"version": "2.0-beta9", "status": "affected", "lessThanOrEqual": "2.14.1"}],
     "2.0-beta9 to 2.14.1"),
    ([{"version": "1.0", "status": "affected"}, {"version": "1.1", "status": "unaffected"},
      {"version": "1.2"}], "1.0, 1.2"),
    ([], ""),
    (None, ""),
    ([{"version": "<b>1.0</b>", "status": "affected"}], "1.0"),
])
def test_versions_text(versions, expected):
    raw = base(affected=[{"vendor": "V", "product": "P", "versions": versions}])
    assert normalize(raw, {}, {})["affected"][0]["versions"] == expected


def test_versions_text_is_capped():
    versions = [{"version": f"1.{i}", "status": "affected"} for i in range(200)]
    raw = base(affected=[{"vendor": "V", "product": "P", "versions": versions}])
    text = normalize(raw, {}, {})["affected"][0]["versions"]
    assert len(text) <= 200 and text.endswith("…")


def test_mozilla_fixture_versions():
    assert norm("CVE-2022-38476")["affected"] == [
        {"vendor": "Mozilla", "vendorSlug": "mozilla", "product": "Firefox ESR",
         "productSlug": "firefoxesr", "versions": "before 102.2"},
        {"vendor": "Mozilla", "vendorSlug": "mozilla", "product": "Thunderbird",
         "productSlug": "thunderbird", "versions": "before 102.2"},
    ]


# --- REJECTED ---------------------------------------------------------------

def test_rejected_record_is_kept_with_its_state_and_reason():
    record = norm("CVE-2000-1248")
    assert record["state"] == "REJECTED"
    assert record["description"].startswith("DO NOT USE THIS CANDIDATE NUMBER.")
    assert record["title"] == "DO NOT USE THIS CANDIDATE NUMBER."
    assert record["cvss"] is None and record["kev"] is None and record["epss"] is None
    assert record["cwe"] == [] and record["affected"] == [] and record["references"] == []


def test_rejected_record_never_carries_kev_or_epss():
    raw = copy.deepcopy(RAW["CVE-2000-1248"])
    record = normalize(raw, {"CVE-2000-1248": {"added": "2020-01-01", "due": "2020-01-02"}},
                       {"CVE-2000-1248": {"score": 0.5, "percentile": 0.5}})
    assert record["kev"] is None and record["epss"] is None


# --- robustness: odd input never crashes and still passes the schema --------

@pytest.mark.parametrize("mangle", [
    lambda r: r["containers"].pop("cna"),
    lambda r: r["containers"]["cna"].update(descriptions="oops"),
    lambda r: r["containers"]["cna"].update(descriptions=[None, {"value": 5}]),
    lambda r: r["containers"]["cna"].update(metrics=[None, "x", {"cvssV3_1": "x"}]),
    lambda r: r["containers"]["cna"].update(problemTypes=[{"descriptions": None}, None]),
    lambda r: r["containers"]["cna"].update(affected=[None, {"vendor": 5, "versions": "x"}]),
    lambda r: r["containers"]["cna"].update(references="https://x.example"),
    lambda r: r["containers"]["cna"].update(title=["not", "text"]),
    lambda r: r["containers"].update(adp="oops"),
    lambda r: r["containers"].update(adp=[None, 5]),
])
def test_odd_input_still_gives_a_valid_record(mangle):
    raw = base()
    mangle(raw)
    record = normalize(raw, {}, {})
    errors = [e.message for e in VALIDATOR.iter_errors(record)]
    assert not errors, errors


@pytest.mark.parametrize("bad_id", [None, "", "CVE-99-1", "<script>", "CVE-2024-1234x"])
def test_a_bad_cve_id_is_an_error(bad_id):
    raw = base()
    raw["cveMetadata"]["cveId"] = bad_id
    with pytest.raises(ValueError, match="CVE ID"):
        normalize(raw, {}, {})


@pytest.mark.parametrize("state", [None, "RESERVED", "published"])
def test_an_unknown_state_is_an_error(state):
    raw = base()
    raw["cveMetadata"]["state"] = state
    with pytest.raises(ValueError, match="state"):
        normalize(raw, {}, {})


def test_every_affected_entry_has_url_safe_slugs():
    slug = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
    for cve_id in RAW:
        for a in norm(cve_id)["affected"]:
            assert a["vendorSlug"] is None or slug.match(a["vendorSlug"]), (cve_id, a)
            assert a["productSlug"] is None or slug.match(a["productSlug"]), (cve_id, a)


def test_odd_vendor_values_still_get_valid_slugs():
    raw = base(affected=[{"vendor": None, "product": 5}, {"vendor": "技术杨工", "product": "n/a"}])
    record = normalize(raw, {}, {})
    assert list(VALIDATOR.iter_errors(record)) == []



def test_placeholder_vendor_becomes_null_and_a_real_product_stays():
    # CVE-2021-22674: vendor "n/a", product "WebAccess/SCADA"
    affected = norm("CVE-2021-22674")["affected"]
    assert affected and all(a["vendor"] is None and a["vendorSlug"] is None for a in affected)
    assert affected[0]["product"] == "WebAccess/SCADA" and affected[0]["productSlug"]


@pytest.mark.parametrize("cve_id", ["CVE-2023-34362", "CVE-2022-38334", "CVE-2024-38292"])
def test_placeholder_product_becomes_null(cve_id):
    # these CNAs give vendor "n/a" and product "n/a": the site shows "Product not specified"
    affected = norm(cve_id)["affected"]
    assert affected and all(a["product"] is None and a["productSlug"] is None for a in affected)
    assert list(VALIDATOR.iter_errors(norm(cve_id))) == []


def test_placeholder_product_of_a_named_vendor_becomes_null():
    raw = base(affected=[{"vendor": "Acme", "product": "N/A", "versions": []}])
    a = normalize(raw, {}, {})["affected"][0]
    assert (a["vendor"], a["vendorSlug"]) == ("Acme", "acme")
    assert (a["product"], a["productSlug"]) == (None, None)


def test_missing_vendor_is_null():
    record = normalize(base(affected=[{"product": "Widget", "versions": []}]), {}, {})
    assert record["affected"][0]["vendor"] is None and record["affected"][0]["vendorSlug"] is None
    assert list(VALIDATOR.iter_errors(record)) == []
