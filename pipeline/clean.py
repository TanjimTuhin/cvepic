"""Turn untrusted source text into plain text with no markup (CLAUDE.md data rules).

Owner decision (T05, option B): formatting tags (<code>, <b>, <p>, <a>, ...) are removed and their
text kept. Any other tag is rewritten with look-alike brackets and no attributes, so a tag name
used as a word keeps its meaning but is never HTML: "<option> elements" -> "‹option› elements",
"<script>x</script>" -> "‹script›x‹/script›". Entities are decoded once. Finally, any "<" that
could still start markup is defused, so the output never contains a tag. A "<" followed by a space
(a comparison, "ESR < 102.2") is left alone.
"""

from __future__ import annotations

import html
import re
import unicodedata

TITLE_MAX = 120
INDEX_DESCRIPTION_MAX = 300
ELLIPSIS = "…"

# Tags whose markup is only formatting: dropped, their text kept.
INLINE_TAGS = frozenset({
    "a", "abbr", "acronym", "b", "big", "cite", "code", "del", "em", "font", "i", "ins", "kbd",
    "mark", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "tt", "u", "var",
})
# Block tags: dropped and replaced by a space, so words on either side do not run together.
BLOCK_TAGS = frozenset({
    "blockquote", "br", "dd", "div", "dl", "dt", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "li",
    "ol", "p", "pre", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "ul",
})
_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9-]*)(?:[\s/][^<>]*)?>")
_MARKUP_START_RE = re.compile(r"<(?=[a-zA-Z/!?])")
_ABBREVIATIONS = frozenset({"e.g.", "i.e.", "etc.", "vs.", "cf.", "approx.", "no.", "ca."})
_SENTENCE_END_RE = re.compile(r"[.!?](?=\s+\S)")


def _tag(match: re.Match[str]) -> str:
    closing, name = match.group(1), match.group(2).lower()
    if name in INLINE_TAGS:
        return ""
    if name in BLOCK_TAGS:
        return " "
    return f"‹{closing}{name}›"


def clean_text(text: str | None) -> str:
    """Remove control and invisible characters, collapse all whitespace."""
    if not text:
        return ""
    kept = []
    for ch in text:
        if ch in "\t\n\r":
            kept.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf"):  # control, zero-width, bidi overrides
            continue
        else:
            kept.append(ch)
    return " ".join("".join(kept).split())


def strip_html(text: str | None) -> str:
    """Plain text from text that may contain HTML (see the module docstring)."""
    if not isinstance(text, str) or not text:
        return ""
    out = _TAG_RE.sub(_tag, text)
    out = html.unescape(out)  # once: "&lt;b&gt;" becomes a tag and is handled below
    out = _TAG_RE.sub(_tag, out)
    out = _MARKUP_START_RE.sub("‹", out)
    return clean_text(out)


def cap(text: str, limit: int) -> str:
    """At most `limit` characters, cut on a word boundary, with "…" when cut."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    space = cut.rfind(" ")
    if space > 0:
        cut = cut[:space]
    return cut.rstrip(" ,;:-") + ELLIPSIS


def first_sentence(text: str) -> str:
    for m in _SENTENCE_END_RE.finditer(text):
        end = m.end()
        word = text[:end].rsplit(" ", 1)[-1].lower()
        if word in _ABBREVIATIONS or word.lstrip("(") in _ABBREVIATIONS:
            continue
        return text[:end]
    return text


def make_title(cna_title: str | None, description: str) -> str:
    """The CNA title if it has text, else the first sentence of the description; max 120."""
    title = strip_html(cna_title) if isinstance(cna_title, str) else ""
    if not title:
        title = first_sentence(clean_text(description))
    return cap(title, TITLE_MAX)


def index_description(description: str) -> str:
    """Short description for the search index only (the full text stays in the record)."""
    return cap(clean_text(description), INDEX_DESCRIPTION_MAX)
