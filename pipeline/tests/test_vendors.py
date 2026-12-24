"""Vendor names (owner decision after T05): a normalisation rule, a match key, a display name,
and vendor_aliases.yaml only for renames the rule cannot catch."""

import re

import pytest
import yaml

from pipeline import vendors
from pipeline.vendors import (
    ALIASES_PATH,
    VendorNames,
    clean_name,
    count_product_spellings,
    count_vendor_spellings,
    is_placeholder,
    is_placeholder_vendor,
    load_aliases,
    product_key,
    url_slug,
    vendor_key,
    vendor_name,
)

SLUG_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")  # must match the schema's slug pattern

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
    assert names.display(None) is None  # no vendor named (placeholder rule, T06)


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

def test_clean_name():
    assert clean_name("  WhatsUp   <i>Gold</i> ") == "whatsup gold"
    assert clean_name(None) == ""


# --- slugs: stable URL-safe ids (owner decision after T05) ------------------

@pytest.mark.parametrize(("key", "expected"), [
    ("microsoft", "microsoft"),  # a plain a-z 0-9 key is its own slug
    ("trendmicro", "trendmicro"),
    ("3cx", "3cx"),
])
def test_plain_keys_are_their_own_slug(key, expected):
    assert url_slug(key) == expected


@pytest.mark.parametrize(("key", "base"), [
    ("b&rindustrialautomation", "b-rindustrialautomation"),
    ("unisoc(shanghai)technologies", "unisoc-shanghai-technologies"),
    ("geutebrück", "geutebruck"),
    ("andy_moyle", "andy-moyle"),
    ("n/a", "n-a"),
    ("https://github.com/rails/rails", "https-github-com-rails-rails"),
])
def test_other_keys_get_a_readable_base_and_a_hash(key, base):
    slug = url_slug(key)
    assert SLUG_RE.match(slug), slug
    assert re.fullmatch(re.escape(base) + r"-[0-9a-f]{8}", slug), slug


@pytest.mark.parametrize("key", ["技术杨工", "", "™", "../../etc"])
def test_every_key_gets_a_valid_slug(key):
    assert SLUG_RE.match(url_slug(key)), url_slug(key)


def test_keys_that_would_flatten_to_one_slug_stay_apart():
    assert len({url_slug(k) for k in ["a&b", "a_b", "a/b", "a(b", "ab", "a-b"]}) == 6


def test_slug_does_not_change_when_the_most_common_spelling_changes():
    day1 = VendorNames.from_counts({"Fortinet": 10, "Fortinet, Inc.": 3})
    day2 = VendorNames.from_counts({"Fortinet": 1, "Fortinet, Inc.": 30, "FORTINET": 2})
    assert day1.display("Fortinet") == "Fortinet"
    assert day2.display("Fortinet") == "Fortinet, Inc."
    assert day1.slug("Fortinet") == day2.slug("Fortinet") == day2.slug("FORTINET") == "fortinet"


def test_product_slug_does_not_change_when_the_most_common_spelling_changes():
    gold, gold2 = ("Progress", "WhatsUp Gold"), ("Progress", "Whatsup gold")
    day1 = VendorNames.from_counts({}, {gold: 5, gold2: 1})
    day2 = VendorNames.from_counts({}, {gold: 1, gold2: 9})
    assert day1.product_display("Progress", "whatsup gold") == "WhatsUp Gold"
    assert day2.product_display("Progress", "whatsup gold") == "Whatsup gold"
    assert day1.product_slug("WhatsUp Gold") == day2.product_slug("Whatsup gold") == "whatsupgold"


def test_alias_groups_share_one_slug():
    names = VendorNames.from_counts({"Zoom Video Communications, Inc.": 5, "Zoom": 1})
    assert names.slug("Zoom") == names.slug("Zoom Communications Inc.") == "zoom"


def test_two_groups_with_one_slug_stop_the_build(monkeypatch):
    monkeypatch.setattr(vendors, "url_slug", lambda key: "same")
    with pytest.raises(ValueError, match="same slug"):
        VendorNames.from_counts({"Acme": 1, "Other": 1})


# --- products: same display rule as vendors ---------------------------------

@pytest.mark.parametrize(("a", "b"), [
    ("WhatsUp Gold", "Whatsup  gold"),
    ("Firefox ESR", "firefox-esr"),
    ("Node.js", "nodejs"),
    ("OpenText™ Content Server", "OpenText Content Server"),
])
def test_product_spellings_that_merge(a, b):
    assert product_key(a) == product_key(b)


@pytest.mark.parametrize(("a", "b"), [
    ("Windows Server", "Windows Server Co"),  # no legal-suffix rule for products
    ("Office", "Office SE"),
    ("Thunderbird", "Firefox"),
])
def test_product_spellings_that_stay_apart(a, b):
    assert product_key(a) != product_key(b)


def test_product_display_is_the_most_common_original_spelling_per_vendor():
    names = VendorNames.from_counts({}, {
        ("Mozilla", "Firefox ESR"): 4, ("Mozilla Corporation", "firefox esr"): 1,
        ("Other", "firefox esr"): 2,
    })
    assert names.product_display("mozilla", "FIREFOX ESR") == "Firefox ESR"
    assert names.product_display("Other", "Firefox ESR") == "firefox esr"  # other vendor's group
    assert names.product_display("Unknown", " New <b>Product</b> ") == "New Product"


def test_count_product_spellings_counts_each_record_once():
    def rec(*pairs):
        affected = [{"vendor": v, "product": p} for v, p in pairs]
        return {"containers": {"cna": {"affected": affected}}}
    counts = count_product_spellings([
        rec(("Acme", "Box"), ("Acme", "Box")), rec(("Acme", "Box"), ("Acme", None)), {"x": 1},
    ])
    assert counts == {("Acme", "Box"): 2}


def test_from_records_reads_vendors_and_products_in_one_pass():
    affected = [{"vendor": "Acme Inc.", "product": "Box"}]
    records = iter([{"containers": {"cna": {"affected": affected}}}])
    names = VendorNames.from_records(records)  # an iterator: read once
    assert names.display("acme") == "Acme Inc."
    assert names.product_display("Acme", "box") == "Box"



# --- placeholder vendors (owner decision 5 at T06) ------------------------------

PLACEHOLDERS = [
    # real spellings in CVE List V5 (counts of 2026-12-24)
    "n/a", "N/A", "unknown", "Unknown", "UNKNOWN", "unspecified", "[UNKNOWN]", "*** n/a ***",
    "NA", "na/",
    # the rest of the list
    "none", "None", "-", "--", "", "   ", None, 5, "Not applicable", "not specified", "N.A.",
    "(none)", "null", "undefined", "TBD",
]
NOT_PLACEHOLDERS = [
    "Microsoft", "n8n", "Nash", "NAS", "NASA", "nanoMQ", "noneshall", "Unknown Horizons",
    "unknown-vendor-x", "Nonesuch Ltd", "na-kd", "腾讯云", "上海灵当信息科技有限公司", "hpe",
    "-vendor-",
]


@pytest.mark.parametrize("raw", PLACEHOLDERS, ids=[repr(r) for r in PLACEHOLDERS])
def test_placeholder_vendors(raw):
    assert is_placeholder_vendor(raw)


@pytest.mark.parametrize("raw", NOT_PLACEHOLDERS)
def test_real_vendor_names_are_not_placeholders(raw):
    assert not is_placeholder_vendor(raw)


def test_placeholder_vendors_have_no_name_and_no_slug():
    names = VendorNames.from_counts({"n/a": 100, "N/A": 5, "Unknown": 7, "Microsoft": 3})
    assert len(names) == 1  # only Microsoft is a vendor group
    for raw in ("n/a", "N/A", "Unknown", "[UNKNOWN]", None, ""):
        assert names.display(raw) is None and names.slug(raw) is None
    assert names.display("Microsoft") == "Microsoft" and names.slug("Microsoft") == "microsoft"


@pytest.mark.parametrize("raw", PLACEHOLDERS, ids=[repr(r) for r in PLACEHOLDERS])
def test_placeholder_products_use_the_same_list(raw):
    assert is_placeholder(raw)
    names = VendorNames.from_counts({"Acme": 1}, {("Acme", "n/a"): 9, ("Acme", "Widget"): 1})
    assert names.product_display("Acme", raw) is None and names.product_slug(raw) is None


@pytest.mark.parametrize("raw", NOT_PLACEHOLDERS + ["https://github.com/rails/rails", "N/A Viewer"])
def test_real_product_names_are_not_placeholders(raw):
    assert not is_placeholder(raw)
    names = VendorNames.from_counts({"Acme": 1}, {("Acme", raw): 1})
    assert names.product_display("Acme", raw) and names.product_slug(raw)


def test_products_of_placeholder_vendors_keep_their_names():
    names = VendorNames.from_counts(
        {"n/a": 2, "unknown": 1},
        {("n/a", "MOVEit Transfer"): 2, ("unknown", "moveit transfer"): 1},
    )
    assert names.product_display("n/a", "moveit transfer") == "MOVEit Transfer"
    assert names.product_display("unknown", "MOVEit Transfer") == "MOVEit Transfer"
    assert names.product_slug("MOVEit Transfer") == "moveittransfer"
