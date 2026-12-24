"""Text cleaning: every source field becomes plain text with no markup (owner decision, T05: B).

Formatting tags are removed and their text kept; any other tag is rewritten with look-alike
brackets (‹option›) so a tag name used as a word keeps its meaning but is never HTML.
"""

import re

import pytest

from pipeline.clean import clean_text, index_description, make_title, strip_html

ANY_TAG = re.compile(r"<[a-zA-Z/!?]")  # what an HTML parser would treat as markup


# --- strip_html -------------------------------------------------------------

@pytest.mark.parametrize(("raw", "expected"), [
    # formatting tags: removed, text kept
    ("A race in the <code>PK11_ChangePW</code> function", "A race in the PK11_ChangePW function"),
    ("<b>bold</b> and <i>italic</i> and <strong>x</strong>", "bold and italic and x"),
    ("<p>One.</p><p>Two.</p>", "One. Two."),
    ("line<br>break<br/>and<br />more", "line break and more"),
    ('see <a href="https://example.org">the advisory</a>', "see the advisory"),
    ("<ul><li>a</li><li>b</li></ul>", "a b"),
    ("<CODE>Upper</CODE>", "Upper"),
    # tag names used as words: meaning kept, never markup
    ("passing HTML containing <option> elements", "passing HTML containing ‹option› elements"),
    ("<script>alert(1)</script>", "‹script›alert(1)‹/script›"),
    ('<img src=x onerror="alert(1)">', "‹img›"),
    ('<svg/onload=alert(1)>', "‹svg›"),
    ("<iframe src='//evil'></iframe>", "‹iframe›‹/iframe›"),
    # entity-encoded tags are decoded once, then handled like real ones
    ("&lt;script&gt;alert(1)&lt;/script&gt;", "‹script›alert(1)‹/script›"),
    ("&lt;code&gt;x&lt;/code&gt;", "x"),
    ("Tom &amp; Jerry &quot;quoted&quot;", 'Tom & Jerry "quoted"'),
    # double-encoded stays as harmless text
    ("&amp;lt;b&amp;gt;", "&lt;b&gt;"),
    # unclosed tags, comments, doctype: no markup can survive
    ("text <script", "text ‹script"),
    ("a <!-- hidden --> b", "a ‹!-- hidden --> b"),
    ("<!DOCTYPE html>", "‹!DOCTYPE html>"),
    ("</ broken", "‹/ broken"),
    # a comparison is not a tag
    ("Firefox ESR < 102.2 and Thunderbird < 102.2", "Firefox ESR < 102.2 and Thunderbird < 102.2"),
    ("a<b and c>d", "ad"),  # a browser reads `<b and c>` as a <b> tag, so it is one here too
    ("x < y > z", "x < y > z"),
    ("", ""),
])
def test_strip_html(raw, expected):
    assert strip_html(raw) == expected


@pytest.mark.parametrize("raw", [
    "<script>alert(document.cookie)</script>",
    "&lt;img src=x onerror=alert(1)&gt;",
    "<scr<script>ipt>alert(1)</script>",
    "<<script>script>",
    "<a href='javascript:alert(1)'>x</a>",
    "<math><mi xlink:href='x'>",
    "<!--<script>-->",
    "<?php echo 1; ?>",
])
def test_no_markup_survives(raw):
    out = strip_html(raw)
    assert not ANY_TAG.search(out), out


def test_none_is_empty():
    assert strip_html(None) == ""


# --- clean_text -------------------------------------------------------------

def test_whitespace_is_collapsed_including_non_breaking_spaces():
    assert clean_text("  2024.0.0,\u00a0a  SQL\n\tInjection  ") == "2024.0.0, a SQL Injection"


def test_control_and_invisible_characters_are_removed():
    # NUL, bell, zero-width space, right-to-left override, byte-order mark
    assert clean_text("a\x00b\x07c\u200bd\u202ee\ufeff") == "abcde"


# --- make_title -------------------------------------------------------------

def test_cna_title_wins():
    assert make_title("Potential XSS vulnerability in jQuery", "In jQuery ...") == (
        "Potential XSS vulnerability in jQuery"
    )


def test_cna_title_is_cleaned():
    assert make_title("  <b>Bad</b>\u00a0title ", "x") == "Bad title"


def test_blank_cna_title_falls_back_to_the_first_sentence():
    desc = "A SQL injection exists in Foo. Attackers can read data."
    assert make_title("  ", desc) == "A SQL injection exists in Foo."
    assert make_title(None, desc) == "A SQL injection exists in Foo."


@pytest.mark.parametrize(("desc", "expected"), [
    ("Version 1.0.3 is affected. More text.", "Version 1.0.3 is affected."),
    ("Bad things, e.g. data loss, can happen. Next.", "Bad things, e.g. data loss, can happen."),
    ("Several parts (i.e. the parser) fail. Next.", "Several parts (i.e. the parser) fail."),
    ("Foo vs. Bar is broken! Next one.", "Foo vs. Bar is broken!"),
    ("Is it broken? Yes.", "Is it broken?"),
    ("No full stop at all", "No full stop at all"),
    ("Ends with a full stop.", "Ends with a full stop."),
    ("before 3.5.0. This", "before 3.5.0."),
])
def test_first_sentence(desc, expected):
    assert make_title(None, desc) == expected


def test_title_is_capped_at_120_characters_on_a_word_boundary():
    desc = ("word " * 60).strip() + "."
    title = make_title(None, desc)
    assert len(title) <= 120 and title.endswith("…")
    assert not title[:-1].endswith(" ") and title[:-1].split(" ")[-1] == "word"


def test_long_cna_title_is_capped_too():
    title = make_title("x" * 50 + " " + "y" * 100, "desc")
    assert title == "x" * 50 + "…"


def test_a_single_huge_word_is_cut_hard():
    title = make_title(None, "a" * 300)
    assert title == "a" * 119 + "…"


def test_no_title_and_no_description_gives_empty():
    assert make_title(None, "") == ""


# --- index_description ------------------------------------------------------

def test_index_description_keeps_short_text():
    assert index_description("Short.") == "Short."


def test_index_description_caps_at_300_on_a_word_boundary():
    text = "lorem " * 100
    out = index_description(text)
    assert len(out) <= 300 and out.endswith("…") and out[:-1].endswith("lorem")
