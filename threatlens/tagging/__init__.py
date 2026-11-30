"""Rule-based tagging (issue #11): platforms, categories and vendor names, from data files only.

    python -m threatlens.tagging retag --dsn …     # re-tag every stored item (one pass, batched)
    python -m threatlens.tagging stats --dsn …     # coverage per tag

Rules live in threatlens/tagging/data/*.json; nothing about any vendor, product
or word is written in this code. Every write to the items table is tagged
(db._upsert_batch calls apply()), so all sources are tagged the same way. Tags
only ever get added; a tag never counts as a visible change.

Security (issue #37): the rule files hold words, not patterns. The code turns
each word into an escaped, whole-word match, so a rule file can never carry a
regular expression that freezes the matcher. Files are checked when loaded.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

DATA = Path(__file__).parent / "data"
MAX_TERM = 80
_TERM_OK = re.compile(r"^[\w .,'/+&()-]+$", re.UNICODE)
_CWE = re.compile(r"^CWE-\d{1,5}$")


class RuleError(ValueError):
    pass


def _words(terms: Iterable[str], where: str) -> re.Pattern[str] | None:
    """One compiled, escaped whole-word alternation for a list of plain words."""
    cleaned = []
    for t in terms:
        if not isinstance(t, str) or not t.strip() or len(t) > MAX_TERM or not _TERM_OK.match(t):
            raise RuleError(f"{where}: {t!r} is not a plain word or phrase (max {MAX_TERM} characters)")
        cleaned.append(re.escape(t.strip().lower()))
    if not cleaned:
        return None
    # longest first so "windows server" wins over "windows" in the same position (both tag the same anyway)
    cleaned.sort(key=len, reverse=True)
    return re.compile(r"(?<![\w-])(?:" + "|".join(cleaned) + r")(?![\w-])")


def _cwes(values: Iterable[str], where: str) -> frozenset[str]:
    out = set()
    for v in values:
        if not isinstance(v, str) or not _CWE.match(v):
            raise RuleError(f"{where}: {v!r} is not a CWE id like CWE-79")
        out.add(v)
    return frozenset(out)


def _strings(values: Any, where: str) -> list[str]:
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise RuleError(f"{where}: expected a list of names")
    return values


@dataclass(frozen=True)
class Rule:
    tag: str
    vendors: frozenset[str] = frozenset()                     # lower case
    terms: re.Pattern[str] | None = None                      # title + product names
    vendor_terms: tuple[tuple[str, re.Pattern[str]], ...] = ()  # (lower-case vendor, words)
    cwes: frozenset[str] = frozenset()
    title_terms: re.Pattern[str] | None = None
    summary_terms: re.Pattern[str] | None = None
    types: frozenset[str] = frozenset()
    only_types: frozenset[str] = frozenset()
    extra_true: tuple[str, ...] = ()


_PLATFORM_KEYS = {"vendors", "terms", "vendor_terms", "cwes", "summary_terms"}
_CATEGORY_KEYS = {"cwes", "title_terms", "summary_terms", "types", "only_types", "extra_true"}


def _rule(tag: str, spec: Any, allowed: set[str], file: str) -> Rule:
    where = f"{file} → {tag}"
    if not isinstance(spec, dict) or not spec or set(spec) - allowed:
        raise RuleError(f"{where}: unknown keys {sorted(set(spec) - allowed) if isinstance(spec, dict) else spec!r}")
    vendor_terms = []
    for pair in spec.get("vendor_terms", []):
        if not (isinstance(pair, list) and len(pair) == 2):
            raise RuleError(f"{where}: vendor_terms entries are [vendor, word]")
        vendor_terms.append((pair[0].lower(), _words([pair[1]], where)))
    return Rule(
        tag=tag,
        vendors=frozenset(v.lower() for v in _strings(spec.get("vendors", []), where)),
        terms=_words(spec.get("terms", []), where),
        vendor_terms=tuple(vendor_terms),
        cwes=_cwes(spec.get("cwes", []), where),
        title_terms=_words(spec.get("title_terms", []), where),
        summary_terms=_words(spec.get("summary_terms", []), where),
        types=frozenset(_strings(spec.get("types", []), where)),
        only_types=frozenset(_strings(spec.get("only_types", []), where)),
        extra_true=tuple(_strings(spec.get("extra_true", []), where)),
    )


@dataclass(frozen=True)
class Rules:
    platforms: tuple[Rule, ...]
    categories: tuple[Rule, ...]
    canonical: dict[str, str] = field(default_factory=dict)  # lower case name -> preferred spelling
    drop: frozenset[str] = frozenset()


def _load_json(path: Path) -> dict[str, Any]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise RuleError(f"{path.name}: expected an object")
    return {k: v for k, v in doc.items() if not k.startswith("_")}


def load_rules(data_dir: Path = DATA) -> Rules:
    plat = _load_json(data_dir / "platforms.json")
    cats = _load_json(data_dir / "categories.json")
    vend = _load_json(data_dir / "vendors.json")
    canonical = {name.lower(): name for name in _strings(vend.get("canonical", []), "vendors.json canonical")}
    aliases = vend.get("aliases", {})
    if not isinstance(aliases, dict):
        raise RuleError("vendors.json aliases: expected an object")
    for alias, name in aliases.items():
        canonical[alias.lower()] = name
    return Rules(
        platforms=tuple(_rule(t, s, _PLATFORM_KEYS, "platforms.json") for t, s in plat.items()),
        categories=tuple(_rule(t, s, _CATEGORY_KEYS, "categories.json") for t, s in cats.items()),
        canonical=canonical,
        drop=frozenset(d.lower() for d in _strings(vend.get("drop", []), "vendors.json drop")),
    )


@lru_cache(maxsize=1)
def rules() -> Rules:
    return load_rules()


# ---------------------------------------------------------------------------
# Applying the rules
# ---------------------------------------------------------------------------

def normalise_vendors(vendors: Iterable[str], r: Rules | None = None) -> list[str]:
    r = r or rules()
    out: list[str] = []
    for v in vendors:
        key = v.strip().lower()
        if not key or key in r.drop:
            continue
        name = r.canonical.get(key, v.strip())
        if name not in out:
            out.append(name)
    return out


def _cwe_ids(extra: dict[str, Any]) -> set[str]:
    raw = extra.get("cwes") or []
    ids = set()
    for c in raw if isinstance(raw, list) else []:
        m = re.match(r"^(CWE-\d{1,5})", str(c).strip())
        if m:
            ids.add(m.group(1))
    return ids


def tags_for(*, type_: str, title: str, summary: str, vendors: list[str], products: list[str],
             extra: dict[str, Any], r: Rules | None = None) -> tuple[list[str], list[str]]:
    """(platforms, categories) for one item, in rule-file order."""
    r = r or rules()
    title_l = title.lower()
    summary_l = summary.lower()
    name_text = " | ".join([title_l, *(p.lower() for p in products)])
    vendors_l = {v.lower() for v in vendors}
    cwes = _cwe_ids(extra)

    platforms = []
    for rule in r.platforms:
        if (rule.vendors & vendors_l
                or (rule.terms and rule.terms.search(name_text))
                or any(v in vendors_l and pat.search(name_text) for v, pat in rule.vendor_terms)
                or (rule.cwes & cwes)
                or (rule.summary_terms and rule.summary_terms.search(summary_l))):
            platforms.append(rule.tag)

    categories = []
    for rule in r.categories:
        words_allowed = not rule.only_types or type_ in rule.only_types
        if ((rule.cwes & cwes)
                or (type_ in rule.types)
                or any(extra.get(flag) is True for flag in rule.extra_true)
                or (words_allowed and rule.title_terms and rule.title_terms.search(title_l))
                or (words_allowed and rule.summary_terms and rule.summary_terms.search(summary_l))):
            categories.append(rule.tag)
    return platforms, categories


def with_standard_vendors(item: Any) -> Any:
    """A copy of a model.Item with vendor names normalised; nothing else changes."""
    vendors = normalise_vendors(item.vendors)
    return item if vendors == item.vendors else item.model_copy(update={"vendors": vendors})


def model_categories(*, type_: str, title: str, summary: str, vendors: list[str]) -> list[str]:
    """Categories the Stage 3 model adds for a vulnerability ([] for other types or without a model)."""
    from . import catmodel
    m = catmodel.load() if type_ in catmodel.APPLIES_TO else None
    if m is None:
        return []
    return m.tags(catmodel.model_text(type_=type_, title=title, summary=summary, vendors=vendors))


# ---------------------------------------------------------------------------
# Owner tag corrections (Stage 3 step 3.5): saved in the admin page, downloaded, reviewed in a
# pull request into data/tag-corrections.json. They win over rules and model: "add" tags are
# always set, "remove" tags are taken off (the only way a tag is ever removed).
# ---------------------------------------------------------------------------

CORRECTIONS = DATA / "tag-corrections.json"
CORRECTIONS_FORMAT = "threatlens-tag-corrections/1"
MAX_CORRECTIONS = 5000
_ITEM_ID = re.compile(r"^[a-z][a-z0-9_]{0,30}:[A-Za-z0-9._:/-]{1,160}$")


@dataclass(frozen=True)
class Correction:
    add: tuple[str, ...]
    remove: tuple[str, ...]


def load_corrections(path: Path = CORRECTIONS, r: Rules | None = None) -> dict[str, Correction]:
    """The reviewed corrections file; a missing file means none. A bad file raises RuleError (CI catches it)."""
    if not path.exists():
        return {}
    allowed = {rule.tag for rule in (r or rules()).categories}
    d = _load_json(path)
    if d.get("format") != CORRECTIONS_FORMAT or not isinstance(d.get("corrections"), dict):
        raise RuleError(f"{path.name}: not a {CORRECTIONS_FORMAT} file")
    if len(d["corrections"]) > MAX_CORRECTIONS:
        raise RuleError(f"{path.name}: more than {MAX_CORRECTIONS} corrections")
    out = {}
    for item_id, c in d["corrections"].items():
        where = f"{path.name}: {item_id!r}"
        if not isinstance(item_id, str) or not _ITEM_ID.match(item_id) or not isinstance(c, dict):
            raise RuleError(f"{where}: not an item id like cve:CVE-2026-1234")
        add, remove = _strings(c.get("add", []), where), _strings(c.get("remove", []), where)
        bad = [t for t in add + remove if t not in allowed]
        if bad or set(add) & set(remove) or not (add or remove):
            raise RuleError(f"{where}: add/remove must be different category names from categories.json ({bad})")
        out[item_id] = Correction(tuple(dict.fromkeys(add)), tuple(dict.fromkeys(remove)))
    return out


@lru_cache(maxsize=1)
def corrections() -> dict[str, Correction]:
    return load_corrections()


def categories_for(*, id_: str, type_: str, title: str, summary: str, vendors: list[str], products: list[str],
                   extra: dict[str, Any], r: Rules | None = None) -> tuple[list[str], list[str], frozenset[str]]:
    """(platforms, categories, removed): rules, then the model (vulnerabilities), then the owner's correction.
    The one place that decides an item's tags: apply() and `retag` both use it."""
    platforms, categories = tags_for(type_=type_, title=title, summary=summary, vendors=vendors,
                                     products=products, extra=extra, r=r)
    categories += [c for c in model_categories(type_=type_, title=title, summary=summary, vendors=vendors)
                   if c not in categories]
    fix = corrections().get(id_)
    if not fix:
        return platforms, categories, frozenset()
    removed = frozenset(fix.remove)
    categories = [c for c in [*categories, *(a for a in fix.add if a not in categories)] if c not in removed]
    return platforms, categories, removed


def apply(item: Any) -> Any:
    """Return a copy of a model.Item with normalised vendors and the rule, model and correction tags added.
    Tags are only ever added, except a tag the owner's correction removes."""
    vendors = normalise_vendors(item.vendors)
    platforms, categories, removed = categories_for(
        id_=item.id, type_=str(getattr(item.type, "value", item.type)), title=item.title, summary=item.summary,
        vendors=vendors, products=item.products, extra=item.extra,
    )
    merged_p = list(dict.fromkeys([*item.platforms, *platforms]))
    merged_c = [c for c in dict.fromkeys([*item.categories, *categories]) if c not in removed]
    if vendors == item.vendors and merged_p == item.platforms and merged_c == item.categories:
        return item
    return item.model_copy(update={"vendors": vendors, "platforms": merged_p, "categories": merged_c})
