"""Vendor names (owner decision after T05): a normalisation rule, a match key, a display name,
and vendor_aliases.yaml only for renames the rule cannot catch."""

import pytest
import yaml

from pipeline.vendors import (
    ALIASES_PATH,
    VendorNames,
    clean_name,
    count_vendor_spellings,
    load_aliases,
    normalize_product,
    vendor_key,
    vendor_name,
)

ALIASES = load_aliases()


# --- the rule ---------------------------------------------------------------

@pytest.mark.parametrize(("raw", "expected"), [
    ("Trend Micro, Inc.", "trend micro"),
    ("Microsoft Corporation", "microsoft"),  # fixture CVE-2018-0845
    ("  MICROSOFT   Corporation ", "microsoft"),
    ("McAfee,LLC", "mcafee"),
    ("McAfee, LLC", "mcafee"),
    ("OpenText™", "opentext"),
    ("Intel®", "intel"),
    ("Projectworlds Pvt. Limited", "projectworlds"),
    ("Unisoc (Shanghai) Technologies Co., Ltd.", "unisoc (shanghai) technologies"),
    ("B&R Industrial Automation GmbH", "b&r industrial automation"),
    ("Schneider Electric SE", "schneider electric"),
    ("Axis Communications AB", "axis communications"),
    ("Simple SA", "simple"),
    ("Becton Dickinson & Co", "becton dickinson &"),  # only the suffix goes; "&" is kept
    ("SAP SE", "sap"),
    ("HP Inc", "hp"),
    ("HP, Inc.", "hp"),
    ("Acme\u00a0Corp", "acme"),
    ("<b>Acme</b> Inc.", "acme"),
    ("Rocket.Chat", "rocketchat"),
    ("mariadb-corporation", "mariadb-corporation"),  # one word: suffix rule does not apply
    ("Inc.", "inc"),  # never strip a name down to nothing
    ("Co Ltd", "co"),
    ("@backstage", "@backstage"),
    ("", ""),
    (None, ""),
    (42, ""),
])
def test_vendor_name_rule(raw, expected):
    assert vendor_name(raw) == expected


@pytest.mark.parametrize(("a", "b"), [
    ("WP Chill", "wpchill"),
    ("@backstage", "Backstage"),
    ("TP Link Systems Inc.", "TP-Link Systems Inc."),
    ("RocketChat", "Rocket.Chat"),
    ("codeprojects", "code-projects"),
    ("HCLSoftware", "HCL Software "),
    ("Red Hat, Inc.", "RedHat"),
    ("Fortinet, Inc.", "Fortinet"),
    ("MongoDB Inc", "MongoDB Inc."),
    ("Siemens\u00a0", "Siemens AG"),
    ("Intel®", "Intel Corporation"),
])
def test_spellings_that_the_rule_merges(a, b):
    assert vendor_key(a, ALIASES) == vendor_key(b, ALIASES)


# Real vendor pairs that are different organisations. None of them may ever merge.
MUST_NOT_MERGE = [
    ("Intel", "Intelbras"),
    ("Intel Corporation", "Intelbras"),
    ("HP", "HPE"),
    ("HP Inc.", "Hewlett Packard Enterprise"),
    ("HP Inc.", "Hewlett Packard Enterprise (HPE)"),
    ("Apple", "Applet"),
    ("Apple", "appleple inc."),
    ("ASUS", "ASUSTOR"),
    ("ASUS", "ASUSTOR Inc."),
    ("Dell", "Della"),
    ("Dell", "Dell EMC"),
    ("Zoom Video Communications, Inc.", "ZoomIt"),
    ("SAP SE", "SAP SuccessFactors"),
    ("Samsung", "Samsung Mobile"),
    ("Sony", "Sonos"),
    ("MariaDB", "MariaDB Foundation"),
]


@pytest.mark.parametrize(("a", "b"), MUST_NOT_MERGE)
def test_must_not_merge(a, b):
    assert vendor_key(a, ALIASES) != vendor_key(b, ALIASES)


# --- aliases: renames the rule cannot catch ---------------------------------

def test_alias_file_holds_only_what_the_rule_cannot_catch():
    assert ALIASES == {
        "zoomvideocommunications": "zoom",
        "zoomcommunications": "zoom",
        "mariadbcorporation": "mariadb",
        "hcl": "hclsoftware",
        "sap_se": "sap",
        "jenkinsproject": "jenkins",
        "qnapsystems": "qnap",
        "unisoc(shanghai)technologies": "unisoc",
    }


@pytest.mark.parametrize(("a", "b"), [
    ("Zoom Video Communications, Inc.", "Zoom"),
    ("Zoom Communications Inc.", "Zoom"),
    ("mariadb-corporation", "MariaDB"),
    ("HCL", "HCL Software"),
    ("SAP_SE", "SAP"),
    ("Jenkins project", "Jenkins"),
    ("QNAP Systems Inc.", "QNAP"),
    ("Unisoc (Shanghai) Technologies Co., Ltd.", "UNISOC"),
])
def test_aliases_merge_renames(a, b):
    assert vendor_key(a, ALIASES) == vendor_key(b, ALIASES)


def test_aliases_never_merge_a_must_not_merge_pair():
    for a, b in MUST_NOT_MERGE:
        assert vendor_key(a, ALIASES) != vendor_key(b, ALIASES), (a, b)


def test_every_name_in_the_file_is_in_rule_form():
    data = yaml.safe_load(ALIASES_PATH.read_text(encoding="utf-8"))
    for canonical, aliases in data.items():
        assert canonical == vendor_name(canonical)
        for alias in aliases:
            assert alias == vendor_name(alias)


@pytest.mark.parametrize(("content", "message"), [
    ("- a\n- b\n", "mapping"),
    ("Zoom: [zoom communications]\n", "not in rule form"),
    ("zoom: [Zoom Communications]\n", "not in rule form"),
    ("zoom: [zoom communications inc]\n", "not in rule form"),
    ("zoom: zoom communications\n", "list"),
    ("zoom: [zoomer]\nzoomy: [zoomer]\n", "more than once"),
    ("zoom: [zoomer]\nzoomer: [zoomest]\n", "also a canonical"),
    ("zoom: [zoom]\n", "itself"),
    ("red hat: [redhat]\n", "the rule already merges"),
    ("code-projects: [codeprojects]\n", "the rule already merges"),
    ("zoom: [42]\n", "not in rule form"),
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


# --- display name: the most common original spelling in the group ----------

def test_display_name_is_the_most_common_original_spelling():
    names = VendorNames.from_counts({"Fortinet": 10, "Fortinet, Inc.": 3, "FORTINET INC": 1})
    assert names.display("Fortinet, Inc.") == "Fortinet"
    assert names.display("fortinet inc.") == "Fortinet"  # unseen spelling of a known group


def test_display_name_spans_alias_groups():
    names = VendorNames.from_counts({"Zoom Video Communications, Inc.": 65, "Zoom": 1})
    assert names.display("Zoom") == "Zoom Video Communications, Inc."


def test_display_name_tie_is_decided_the_same_way_every_day():
    a = VendorNames.from_counts({"Microsoft Corporation": 1, "Microsoft": 1})
    b = VendorNames.from_counts({"Microsoft": 1, "Microsoft Corporation": 1})
    assert a.display("Microsoft Corporation") == b.display("microsoft") == "Microsoft"


def test_display_name_of_an_unknown_vendor_is_its_cleaned_spelling():
    names = VendorNames.from_counts({})
    assert names.display("  Some <b>New</b>\u00a0Vendor ") == "Some New Vendor"
    assert names.display(None) == ""


def test_display_name_is_plain_text():
    names = VendorNames.from_counts({"<b>Acme</b>\tInc.": 5, "Acme": 1})
    assert names.display("Acme") == "Acme Inc."
    loud = VendorNames.from_counts({"<script>x</script>": 1})
    assert loud.display("<script>x</script>") == "‹script›x‹/script›"


def test_count_vendor_spellings_counts_each_record_once():
    def rec(*vendors):
        affected = [{"vendor": v} for v in vendors]
        return {"containers": {"cna": {"affected": affected}}}
    counts = count_vendor_spellings([
        rec("Acme", "Acme"), rec("Acme", "Acme Inc."), rec(None, 5, ""), {"containers": "x"}, {},
    ])
    assert counts == {"Acme": 2, "Acme Inc.": 1}


# --- products ---------------------------------------------------------------

def test_clean_name_and_normalize_product():
    assert clean_name("  WhatsUp   <i>Gold</i> ") == "whatsup gold"
    assert normalize_product("  WhatsUp   Gold ") == "whatsup gold"
    assert normalize_product("https://github.com/rails/rails") == "https://github.com/rails/rails"
    assert normalize_product(None) == ""
