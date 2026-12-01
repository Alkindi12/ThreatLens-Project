"""Reader-facing text clean-up, done when the data files are written (v2).

The database keeps every source's own text unchanged; only what the page, the feeds and the
email show is cleaned here. Every function is idempotent: cleaning cleaned text changes
nothing, so the same functions also upgrade files written by older versions (publish.py).

- A title that is only an identifier ("CVE-2026-8863") is replaced by the first part of the
  description, when there is one.
- Linux kernel records: titles are commit subjects ("ntfs: fail the mount ...") and every
  description opens with the same sentence; the title says "Linux kernel: ..." instead and
  the description starts with what changed.
- GitHub advisories are Markdown: heading marks, code marks, bold and link syntax are removed,
  and the text stops before the proof of concept, references and credits.
"""

from __future__ import annotations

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


def _one_line(text: str) -> str:
    return _SPACE.sub(" ", text or "").strip()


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
    s = summary or ""
    if is_kernel(s):
        s = _KERNEL_LEAD.sub("", s, count=1)
        subject = title[len(_KERNEL_TITLE):] if title.startswith(_KERNEL_TITLE) else title
        if subject and s.startswith(subject):
            s = s[len(subject):]
    s = clean_markdown(s)
    return _one_line(s)


def display_title(title: str, summary: str, ids: Iterable[str]) -> str:
    """The title a reader sees (see the module text). `summary` is the source's own text."""
    t = _one_line(title)
    kernel = is_kernel(summary)
    if (not t or is_id_only(t, ids)) and summary:
        body = display_summary(summary, "")
        if body:
            t = title_from_text(body)
    else:
        t = clean_markdown(t)
    if kernel and t and not t.lower().startswith("linux"):
        t = _KERNEL_TITLE + t
    return t


def clean_item(title: str, summary: str, ids: Iterable[str]) -> tuple[str, str]:
    """(title, summary) as published. Run on the source text, or again on published text."""
    ids = list(ids or ())
    new_title = display_title(title, summary, ids)
    return new_title, display_summary(summary, title)
