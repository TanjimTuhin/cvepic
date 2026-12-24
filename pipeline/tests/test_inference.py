"""T06: engine inference from the description (DESIGN 16.6), including false positives."""

import pytest

from pipeline.engines import KEYWORDS_PATH, infer_engine, load_keyword_rules


@pytest.mark.parametrize(("description", "engine"), [
    # real descriptions (CVE List V5)
    ("The WP Fastest Cache WordPress plugin before 0.9.5 does not escape user input in the "
     "set_urls_with_terms method before using it in a SQL statement, leading to an SQL injection "
     "exploitable by low privilege users such as subscriber", "sqli"),          # CVE-2021-24869
    ("SQL injection vulnerability in PHPGurukul Student Record System v 4.0 allows remote "
     "attackers to execute arbitrary SQL statements, via the id parameter to edit-std.php.",
     "sqli"),                                                                     # CVE-2021-26764
    ("LMA ISIDA Retriever 5.2 allows SQL Injection.", "sqli"),                    # CVE-2021-26904
    # "Prior to ..." opens many real descriptions and must not block
    ("Prior to version 2.3, the admin panel is vulnerable to SQL injection.", "sqli"),
    ("A stored cross-site scripting vulnerability in the comment form.", "xss"),
    ("Cross Site Scripting in the search box.", "xss"),
    ("Reflected XSS via the q parameter.", "xss"),
    ("Multiple SQL injections in the report module.", "sqli"),
    ("A path traversal in the file download endpoint.", "traversal"),
    ("Directory traversal allows reading arbitrary files.", "traversal"),
    ("SQL-injection in login.php", "sqli"),
    ("(XSS) in the profile page", "xss"),
])
def test_clear_keywords_infer_an_engine(description, engine):
    assert infer_engine(description) == engine


@pytest.mark.parametrize("description", [
    # the ticket's false positives
    "The login form is not vulnerable to SQL injection.",
    "This release fixes a previous XSS issue in another component.",
    "The js-xss library before 1.0 allows a denial of service.",
    "A memory leak in xss-clean when parsing large inputs.",
    "SQL injection and cross-site scripting in the admin panel.",
    "A path traversal that leads to command injection.",
    "SQL injection in the API, and an SSRF in the webhook handler.",
    # more look-alikes
    "Uses xss.js for output encoding; a race condition crashes the worker.",
    "anti_xss filter bypass leads to a crash.",
    "SQLite database corruption.",
    "Information disclosure in the status page.",
    "The product is not affected by path traversal.",
    "",
])
def test_unclear_descriptions_infer_nothing(description):
    assert infer_engine(description) is None


# Owner decision 3 (T06): XXE, "XML external entity" or "XML injection" in a description means
# its XSS is a consequence of an XML attack, so xss is not inferred. Real descriptions:
XML_ATTACKS = {
    "CVE-2020-25817": (
        "SilverStripe through 4.6.0-rc1 has an XXE Vulnerability in CSSContentParser. A developer "
        "utility meant for parsing HTML within unit tests can be vulnerable to XML External Entity "
        "(XXE) attacks. When this developer utility is misused for purposes involving external or "
        "user submitted data in custom project code, it can lead to vulnerabilities such as XSS on "
        "HTML output rendered through this custom code. This is now mitigated by disabling "
        "external entities during parsing. (The correct CVE ID year is 2020 [CVE-2020-25817, not "
        "CVE-2021-25817])."),
    "CVE-2026-41650": (
        "fast-xml-parser allows users to process XML from JS object without C/C++ based libraries "
        "or callbacks. Prior to version 5.7.0, XMLBuilder does not escape the \"-->\" sequence in "
        "comment content or the \"]]>\" sequence in CDATA sections when building XML from "
        "JavaScript objects. This allows XML injection when user-controlled data flows into "
        "comments or CDATA elements, leading to XSS, SOAP injection, or data manipulation. This "
        "issue has been patched in version 5.7.0."),
}


@pytest.mark.parametrize("cve_id", XML_ATTACKS)
def test_xss_from_an_xml_attack_is_not_inferred(cve_id):
    assert infer_engine(XML_ATTACKS[cve_id]) is None


@pytest.mark.parametrize("text", [
    "An XXE flaw lets attackers cause stored XSS.",
    "XML External Entity processing leads to cross-site scripting.",
    "XML-injection in the export, resulting in XSS.",
])
def test_xml_attack_words_block_xss_anywhere_in_the_text(text):
    assert infer_engine(text) is None


def test_xml_attack_words_do_not_block_other_classes():
    assert infer_engine("SQL injection in the XML export page.") == "sqli"
    assert infer_engine("Path traversal in the XXE-safe parser's file loader.") == "traversal"


def test_a_product_named_like_a_class_is_not_a_match():
    # the "xss" npm package: its own name is not a description of an XSS weakness
    assert infer_engine("xss before 0.3.4 allows a denial of service.", ["xss"]) is None
    # ...but a real XSS in that product is still found elsewhere in the text
    assert infer_engine("XSS Filter has a cross-site scripting bypass.", ["XSS Filter"]) == "xss"


def test_a_blocked_sentence_does_not_hide_a_clear_one():
    text = ("Fixes a previous XSS issue in another component. "
            "This release also fixes a stored cross-site scripting in the editor.")
    assert infer_engine(text) == "xss"


def test_keyword_rules_file_holds_the_approved_classes():
    rules = load_keyword_rules()
    assert set(rules.infer) == {"sqli", "xss", "traversal"}  # owner decision B
    assert set(rules.detect_only) == {
        "cmdi", "ssrf", "deserialization", "memory-overflow", "uaf", "auth-idor",
    }
    assert "previous" in rules.block_phrases and "not vulnerable" in rules.block_phrases
    assert "prior" not in rules.block_phrases
    assert set(rules.not_with) == {"xss"}
    assert len(rules.not_with["xss"]) == 3   # xxe, xml external entity, xml injection


@pytest.mark.parametrize(("content", "message"), [
    ("- a\n", "mapping"),
    ("infer: {}\ndetect_only: {}\nblock_phrases: [x]\nextra: 1\n", "unknown"),
    ("infer: {Sqli: [sql injection]}\ndetect_only: {}\nblock_phrases: [x]\n", "class"),
    ("infer: {sqli: []}\ndetect_only: {}\nblock_phrases: [x]\n", "list"),
    ("infer: {sqli: [SQL Injection]}\ndetect_only: {}\nblock_phrases: [x]\n", "keyword"),
    ("infer: {sqli: [sql injection]}\ndetect_only: {sqli: [sqli]}\nblock_phrases: [x]\n",
     "both"),
    ("infer: {sqli: ['sql(injection']}\ndetect_only: {}\nblock_phrases: [x]\n", "keyword"),
    ("infer: {sqli: [sql injection]}\ndetect_only: {}\n", "block_phrases"),
    ("infer: {sqli: [sql injection]}\ndetect_only: {}\nblock_phrases: [x]\n"
     "not_with: {xss: [xxe]}\n", "not_with"),
    ("infer: {xss: [xss]}\ndetect_only: {}\nblock_phrases: [x]\nnot_with: {xss: []}\n", "list"),
])
def test_bad_keyword_files_are_rejected(tmp_path, content, message):
    p = tmp_path / "k.yaml"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_keyword_rules(p)


def test_keyword_file_is_loaded_safely(tmp_path):
    import yaml
    p = tmp_path / "k.yaml"
    p.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_keyword_rules(p)


def test_default_rules_path():
    assert KEYWORDS_PATH.name == "engine_keywords.yaml"
