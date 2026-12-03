"""Reader-facing text clean-up, done when the data files are written (1.1).

The database keeps every source's own text unchanged; only what the page, the feeds and the
email show is cleaned here. Every function is idempotent: cleaning cleaned text changes
nothing, so the same functions also upgrade files written by older versions (publish.py).

- A title that is only an identifier ("CVE-2026-8863") is replaced by the first part of the
  description, when there is one.
- Linux kernel records: titles are commit subjects ("ntfs: fail the mount ...") and every
  description opens with the same sentence; the title says "Linux kernel: ..." instead and
  the description starts with what changed.
- A title that names neither the product nor the vendor gets the product in front
  ("Firefox: Privilege escalation in ..."), except for Linux distributions' package
  titles; a doubled package name ("Sssd: sssd: ...") is said once.
- HTML character codes some records carry as text ("Appointments &amp; Services") are decoded.
- GitHub advisories are Markdown: heading marks, code marks, bold and link syntax are removed,
  and the text stops before the proof of concept, references and credits.
"""

from __future__ import annotations

import html
import re
from typing import Iterable

TITLE_MAX = 200
DERIVED_TITLE_MAX = 140   # a title made from the description: about one line on a phone

KERNEL_LEAD = "In the Linux kernel, the following vulnerability has been resolved:"
_KERNEL_LEAD = re.compile(r"^\s*In the Linux kernel,? the following vulnerability has been resolved:?\s*", re.I)
_KERNEL_TITLE = "Linux kernel: "

_REPORTED_FROM = re.compile(r"^\s*Reported (?:from|at|in) https?://\S+\s*", re.I)
# Sections a reader of a short summary does not need; the text ends where one starts.
_STOP_SECTIONS = ("proof of concept", "poc", "steps to reproduce", "reproduction", "references", "credits",
                  "credit", "timeline", "acknowledgements", "acknowledgments", "resources")
_LEAD_SECTIONS = ("summary", "description", "overview", "impact", "vulnerability details", "details")
_HEADING = re.compile(r"(?:^|(?<=\s))#{2,6}\s+(?=[A-Z])")   # "### Summary"; never "#1", "C#", "`#`"
_QUOTE = re.compile(r"(?:^|(?<=\s))>(?:\s*>)*\s+")   # "> > text" block quotes (only in Markdown text)
_MD_LINK = re.compile(r"\[([^\]\n]{1,200})\]\((?:https?://|/)[^)\s]{0,500}\)")
_SPACE = re.compile(r"\s+")
_DOUBLED = re.compile(r"^([\w.+-]{2,40}): \1: ", re.I)
# Distributions name the package in the title; their product names ("Red Hat Enterprise Linux 10") are not
# what is affected, so they are never put in front.
_DISTRIBUTORS = {"red hat", "canonical", "ubuntu", "debian", "suse", "opensuse", "fedora project"}
NAME_MAX = 40
_NAME_WORD = re.compile(r"[a-z0-9]{3,}")
_NAME_STOP = {"the", "inc", "ltd", "corp", "corporation", "software", "foundation", "and", "for", "project",
              "team", "community", "com", "www", "org", "technologies", "systems", "group", "limited", "llc",
              "gmbh", "n/a"}


_ENTITY = re.compile(r"&(?:[a-zA-Z]{2,8}|#\d{1,7}|#x[0-9a-fA-F]{1,6});")


def _one_line(text: str) -> str:
    return _SPACE.sub(" ", text or "").strip()


def decode_entities(text: str) -> str:
    """"&amp;" -> "&", also when a source escaped twice ("&amp;amp;"); repeated until nothing changes,
    so decoding published text again is a no-op. The page sets text, never HTML, so "&lt;" becoming
    "<" is shown as the character."""
    for _ in range(3):
        if not _ENTITY.search(text):
            break
        text = html.unescape(text)
    return text


def is_id_only(title: str, ids: Iterable[str]) -> bool:
    """True when the title is nothing but one of the item's identifiers (any case)."""
    t = (title or "").strip().upper()
    return bool(t) and t in {str(i).strip().upper() for i in ids or ()}


def is_kernel(summary: str) -> bool:
    return bool(_KERNEL_LEAD.match(summary or ""))


def title_from_text(text: str, limit: int = DERIVED_TITLE_MAX) -> str:
    """The description as a title: its first sentence when short enough, else cut at a word."""
    text = _one_line(text)
    first = re.split(r"(?<=[a-z0-9)\]])\. (?=[A-Z])", text, maxsplit=1)[0]
    if len(first) <= limit:
        text = first
    if len(text) <= limit:
        return text.rstrip(".")
    return text[:limit].rsplit(" ", 1)[0].rstrip(" ,;:.") + " …"


def clean_markdown(text: str) -> str:
    """Plain text from a one-line Markdown description (GitHub advisories). Repeated until
    nothing changes, so cleaning published text again is a no-op."""
    s = text or ""
    for _ in range(4):
        out = _clean_markdown_once(s)
        if out == s:
            break
        s = out
    return s


def _clean_markdown_once(text: str) -> str:
    s = _REPORTED_FROM.sub("", text)
    if "#" not in s and "`" not in s and "**" not in s and "](" not in s:
        return s
    # cut at the first section a short summary does not need
    for m in _HEADING.finditer(s):
        rest = s[m.end():].lower()
        if any(rest.startswith(name) for name in _STOP_SECTIONS) and s[:m.start()].strip():
            s = s[:m.start()].rstrip()
            break
    # a lead heading at the very start says nothing ("### Summary The ..."); others become "Name:"
    head = _HEADING.match(s)
    if head:
        rest = s[head.end():]
        for name in _LEAD_SECTIONS:
            if rest.lower().startswith(name + " "):
                s = rest[len(name):]
                break
    if _HEADING.search(s):
        s = _QUOTE.sub(" ", _HEADING.sub("", s))
    s = _MD_LINK.sub(r"\1", s)
    s = s.replace("**", "").replace("`", "")
    return _one_line(s)


def display_summary(summary: str, title: str = "") -> str:
    s = decode_entities(summary or "")
    title = decode_entities(title or "")
    if is_kernel(s):
        s = _KERNEL_LEAD.sub("", s, count=1)
        subject = title[len(_KERNEL_TITLE):] if title.startswith(_KERNEL_TITLE) else title
        if subject and s.startswith(subject):
            s = s[len(subject):]
    s = clean_markdown(s)
    return _one_line(s)


def _named(title: str, name: str) -> bool:
    """True when the title already says `name` (a word of it, or the name written without spaces)."""
    low = title.lower()
    if re.search(r"(?<![a-z0-9])" + re.escape(name.strip().lower()) + r"(?![a-z0-9])", low):
        return True                       # the whole name, also short ones such as "ws" or "h2"
    words = {w for w in _NAME_WORD.findall(name.lower()) if w not in _NAME_STOP}
    if words & set(_NAME_WORD.findall(low)):
        return True
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    return len(compact) >= 3 and compact in re.sub(r"[^a-z0-9]", "", low)


def with_product(title: str, vendors: Iterable[str], products: Iterable[str]) -> str:
    """The title with the product (or vendor) in front when it names neither (see the module text)."""
    title = _DOUBLED.sub(r"\1: ", title)
    vendors, products = [v for v in vendors or () if v], [p for p in products or () if p]
    if not title or not (vendors or products):
        return title
    if any(v.strip().lower() in _DISTRIBUTORS for v in vendors[:1]):
        return title
    names = products[:1] + vendors[:1]
    if any(_named(title, n) for n in names):
        return title
    # many products (a Microsoft release lists every Windows version): the vendor says it better
    order = vendors[:1] + products[:1] if len(products) > 2 else names
    name = next((n for n in order if len(n) <= NAME_MAX and n.strip().lower() not in _NAME_STOP), "")
    return f"{name.strip()}: {title}" if name else title


def display_title(title: str, summary: str, ids: Iterable[str],
                  vendors: Iterable[str] = (), products: Iterable[str] = ()) -> str:
    """The title a reader sees (see the module text). `summary` is the source's own text."""
    t = _one_line(decode_entities(title))
    summary = decode_entities(summary or "")
    kernel = is_kernel(summary)
    if (not t or is_id_only(t, ids)) and summary:
        body = display_summary(summary, "")
        if body:
            t = title_from_text(body)
    else:
        t = clean_markdown(t)
    if kernel and t and not t.lower().startswith("linux"):
        return _KERNEL_TITLE + t
    return with_product(t, vendors, products)


def clean_item(title: str, summary: str, ids: Iterable[str],
               vendors: Iterable[str] = (), products: Iterable[str] = ()) -> tuple[str, str]:
    """(title, summary) as published. Run on the source text, or again on published text."""
    ids = list(ids or ())
    new_title = display_title(title, summary, ids, vendors, products)
    return new_title, display_summary(summary, title)
