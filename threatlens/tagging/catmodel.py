"""Stage 3: the category model (design decision 2026-11-25), pure Python, no extra packages.

A small text classifier adds vulnerability-kind categories that the rules (CWE + words) miss.
It is trained on a local copy of the database by scripts/train_category_model.py (scikit-learn,
training only) and shipped as data/category-model.json: words, their weights and one threshold
per category. Loading never runs code (JSON only, no pickle) and every value is checked; a missing
or broken file turns the model off and the rules alone tag, as before Stage 3.

Scoring repeats scikit-learn's TfidfVectorizer (lowercase, tokens of 2+ word characters, 1-2 word
n-grams, sublinear tf, idf, l2 norm) and a one-vs-rest logistic regression.
"""
from __future__ import annotations

import json
import logging
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger(__name__)

PATH = Path(__file__).parent / "data" / "category-model.json"
FORMAT = "threatlens-category-model/1"
MAX_BYTES = 8_000_000        # refuse anything bigger than the shipped file could ever be
MAX_TERMS = 100_000
MAX_TEXT = 20_000            # characters scored per item (long kernel commit messages are cut)
APPLIES_TO = frozenset({"vulnerability", "exploited_vulnerability"})
_TOKEN = re.compile(r"(?u)\b\w\w+\b")
_META = re.compile(r"[^a-z0-9]+")
# commit hashes and similar ids (7+ hex characters with a digit and a letter): noise for the model, and
# a committed model file full of them would look like leaked secrets to the CI secret scan
_HEX_ID = re.compile(r"\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{7,}\b")


class ModelError(ValueError):
    pass


@dataclass(frozen=True)
class CategoryModel:
    classes: tuple[str, ...]
    thresholds: tuple[float, ...]
    intercepts: tuple[float, ...]
    terms: dict[str, tuple[float, tuple[float, ...]]]   # term -> (idf, weight per class)
    scale: float

    def probabilities(self, text: str) -> list[float]:
        tokens = _TOKEN.findall(text[:MAX_TEXT].lower())
        counts: dict[str, int] = {}
        for gram in (*tokens, *(f"{a} {b}" for a, b in zip(tokens, tokens[1:]))):
            if gram in self.terms:
                counts[gram] = counts.get(gram, 0) + 1
        values = {g: (1.0 + math.log(n)) * self.terms[g][0] for g, n in counts.items()}
        norm = math.sqrt(sum(v * v for v in values.values())) or 1.0
        out = []
        for j, b in enumerate(self.intercepts):
            z = b + sum(v / norm * self.terms[g][1][j] / self.scale for g, v in values.items())
            out.append(1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z)))))
        return out

    def tags(self, text: str) -> list[str]:
        return [c for c, p, t in zip(self.classes, self.probabilities(text), self.thresholds) if p >= t]


def model_text(*, type_: str, title: str, summary: str, vendors: Iterable[str]) -> str:
    """The exact text the model was trained on: title, summary, then type and vendor tokens."""
    meta = [f"zztype_{_META.sub('_', type_.lower()).strip('_')}"]
    meta += [f"zzvendor_{_META.sub('_', v.lower()).strip('_')}" for v in list(vendors)[:3]]
    return _HEX_ID.sub(" ", f"{title} . {summary or ''}") + f" {' '.join(meta)}"


def _num(v: Any, where: str, lo: float = -1e6, hi: float = 1e6) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not lo <= v <= hi:
        raise ModelError(f"{where}: {v!r} is not a number in [{lo}, {hi}]")
    return float(v)


def parse(raw: bytes, allowed_tags: Iterable[str]) -> CategoryModel:
    if len(raw) > MAX_BYTES:
        raise ModelError(f"model file is {len(raw)} bytes, more than {MAX_BYTES}")
    d = json.loads(raw)
    if not isinstance(d, dict) or d.get("format") != FORMAT:
        raise ModelError(f"not a {FORMAT} file")
    classes = d.get("classes")
    allowed = set(allowed_tags)
    if not isinstance(classes, list) or not classes or len(set(classes)) != len(classes) \
            or not all(isinstance(c, str) and c in allowed for c in classes):
        raise ModelError(f"classes must be distinct category names from categories.json, got {classes!r}")
    n = len(classes)

    def vec(key: str, lo: float, hi: float) -> tuple[float, ...]:
        v = d.get(key)
        if not isinstance(v, list) or len(v) != n:
            raise ModelError(f"{key}: expected {n} numbers")
        return tuple(_num(x, key, lo, hi) for x in v)

    thresholds = vec("thresholds", 0.0, 1.0)
    intercepts = vec("intercepts", -1e3, 1e3)
    scale = _num(d.get("scale"), "scale", 1.0, 1e9)
    raw_terms = d.get("terms")
    if not isinstance(raw_terms, dict) or not 0 < len(raw_terms) <= MAX_TERMS:
        raise ModelError(f"terms: expected 1..{MAX_TERMS} entries")
    terms = {}
    for t, row in raw_terms.items():
        if not isinstance(t, str) or not 2 <= len(t) <= 200 or not isinstance(row, list) or len(row) != n + 1:
            raise ModelError(f"terms[{t!r}]: expected [idf, {n} weights]")
        terms[t] = (_num(row[0], f"idf of {t!r}", 0.0, 100.0),
                    tuple(_num(x, f"weight of {t!r}", -1e9, 1e9) for x in row[1:]))
    return CategoryModel(tuple(classes), thresholds, intercepts, terms, scale)


@lru_cache(maxsize=1)
def load(path: Path = PATH) -> CategoryModel | None:
    """The shipped model, or None (rules only) when the file is missing or fails a check."""
    from . import rules
    try:
        return parse(path.read_bytes(), (r.tag for r in rules().categories))
    except FileNotFoundError:
        return None
    except (ModelError, ValueError, OSError) as e:
        log.warning("category model off (%s): rules alone tag categories", e)
        return None
