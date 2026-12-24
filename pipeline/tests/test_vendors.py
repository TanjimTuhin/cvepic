"""Vendor and product names: lowercase, trimmed, and mapped through vendor_aliases.yaml."""

import pytest
import yaml

from pipeline.vendors import (
    ALIASES_PATH,
    clean_name,
    load_aliases,
    normalize_product,
    normalize_vendor,
)

ALIASES = load_aliases()


def test_seed_holds_the_owner_approved_first_20_aliases():
    assert ALIASES == {
        "microsoft corporation": "microsoft",
        "microsoft, inc": "microsoft",
        "google inc.": "google",
        "google llc": "google",
        "oracle corporation": "oracle",
        "ibm corporation": "ibm",
        "red hat, inc.": "red hat",
        "redhat": "red hat",
        "dell inc.": "dell",
        "siemens ag": "siemens",
        "jenkins project": "jenkins",
        "sap se": "sap",
        "sap_se": "sap",
        "codeprojects": "code-projects",
        "qualcomm, inc.": "qualcomm",
        "mediatek, inc.": "mediatek",
        "qnap systems inc.": "qnap",
        "unisoc (shanghai) technologies co., ltd.": "unisoc",
        "progress software corporation": "progress software",
        "buffalo inc.": "buffalo",
    }


def test_every_name_in_the_file_is_already_normalised():
    data = yaml.safe_load(ALIASES_PATH.read_text(encoding="utf-8"))
    for canonical, aliases in data.items():
        assert canonical == clean_name(canonical)
        for alias in aliases:
            assert alias == clean_name(alias)


@pytest.mark.parametrize(("content", "message"), [
    ("- a\n- b\n", "mapping"),
    ("Microsoft: [microsoft corporation]\n", "not normalised"),
    ("microsoft: [Microsoft Corporation]\n", "not normalised"),
    ("microsoft: microsoft corporation\n", "list"),
    ("microsoft: [microsoft corporation]\nmsft: [microsoft corporation]\n", "more than once"),
    ("microsoft: [ms]\nms: [msft]\n", "also a canonical"),
    ("microsoft: [microsoft]\n", "itself"),
    ("microsoft: [42]\n", "not normalised"),
    ("'': [x]\n", "empty"),
])
def test_bad_alias_files_are_rejected(tmp_path, content, message):
    p = tmp_path / "aliases.yaml"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_aliases(p)


def test_alias_file_is_loaded_safely(tmp_path):
    p = tmp_path / "aliases.yaml"
    p.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_aliases(p)


@pytest.mark.parametrize(("raw", "expected"), [
    ("Microsoft Corporation", "microsoft"),  # fixture CVE-2018-0845
    ("Microsoft", "microsoft"),  # fixture CVE-2024-38204
    ("  MICROSOFT   Corporation ", "microsoft"),
    ("Red Hat", "red hat"),
    ("RED HAT", "red hat"),
    ("RedHat", "red hat"),
    ("Red Hat, Inc.", "red hat"),
    ("SAP_SE", "sap"),
    ("BUFFALO INC.", "buffalo"),
    ("Linux", "linux"),
    ("Some New Vendor", "some new vendor"),  # unknown names pass through, lowercased
    ("Acme\u00a0Corp", "acme corp"),  # no automatic suffix stripping (owner decision T05)
    ("<b>Acme</b>", "acme"),
    ("", ""),
    (None, ""),
])
def test_normalize_vendor(raw, expected):
    assert normalize_vendor(raw, ALIASES) == expected


def test_normalize_product():
    assert normalize_product("  WhatsUp   Gold ") == "whatsup gold"
    assert normalize_product("https://github.com/rails/rails") == "https://github.com/rails/rails"
    assert normalize_product(None) == ""
