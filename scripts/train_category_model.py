"""Train the Stage 3 category model and write threatlens/tagging/data/category-model.json.

Runs on the owner's computer only, against a LOCAL restored copy of the database (docs/backup.md),
so training never reads from Neon. Needs scikit-learn and psycopg in a separate virtual
environment (training only; the hourly run scores the model in pure Python):

    python -m venv ~/tl-train && ~/tl-train/bin/pip install scikit-learn "psycopg[binary]"
    ~/tl-train/bin/python scripts/train_category_model.py --dsn postgresql://…/threatlens_ml

Recipe (Stage 3.2, design decisions 2026-11-25): vulnerabilities only, ordered by publish date;
fit = oldest 68 %, validation = next 12 % (thresholds), test = newest 20 % (never used here; the
G3 held-back items come from it). Target = the categories the rules give with CWE and words.
TF-IDF (1-2 word n-grams) + one-vs-rest logistic regression with balanced class weights.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import psycopg
from psycopg.rows import dict_row
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from sklearn.preprocessing import MultiLabelBinarizer

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from threatlens import tagging  # noqa: E402
from threatlens.tagging import catmodel  # noqa: E402

# the vulnerability kinds (categories.json entries matched by CWE); themes like Ransomware stay rule-only
CLASSES = ["Remote code execution", "Privilege escalation", "Information disclosure", "Access control bypass",
           "Injection", "Cross-site scripting", "Memory corruption", "Path traversal", "Denial of service"]
THRESHOLD_GRID = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)
SCALE = 1000.0


def load(dsn: str) -> list[dict]:
    with psycopg.connect(dsn, row_factory=dict_row) as c:
        return c.execute(
            "SELECT id, type, title, coalesce(summary,'') summary, extra, vendors, products FROM items "
            "WHERE type = ANY(%s) ORDER BY published_at, id", (sorted(catmodel.APPLIES_TO),)).fetchall()


def target(r: dict) -> set[str]:
    """Rules (CWE + words), then the owner's reviewed corrections (data/tag-corrections.json) win."""
    _, cats = tagging.tags_for(type_=r["type"], title=r["title"], summary=r["summary"], vendors=r["vendors"] or [],
                               products=r["products"] or [], extra=r["extra"])
    out = set(cats)
    fix = tagging.corrections().get(r["id"])
    if fix:
        out = (out | set(fix.add)) - set(fix.remove)
    return out & set(CLASSES)


def text(r: dict) -> str:
    return catmodel.model_text(type_=r["type"], title=r["title"], summary=r["summary"], vendors=r["vendors"] or [])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--max-features", type=int, default=40_000)
    ap.add_argument("--out", type=Path, default=catmodel.PATH)
    a = ap.parse_args()

    rows = load(a.dsn)
    n_fit, n_val = int(len(rows) * 0.68), int(len(rows) * 0.80)
    fit = [(r, target(r)) for r in rows[:n_fit]]
    fit = [(r, t) for r, t in fit if t]
    val = [(r, target(r)) for r in rows[n_fit:n_val]]
    val = [(r, t) for r, t in val if t]

    mlb = MultiLabelBinarizer(classes=CLASSES)
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=a.max_features, sublinear_tf=True)
    X = vec.fit_transform([text(r)[:catmodel.MAX_TEXT] for r, _ in fit])
    clf = OneVsRestClassifier(LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced"), n_jobs=-1).fit(
        X, mlb.fit_transform([t for _, t in fit]))
    Pv = clf.predict_proba(vec.transform([text(r)[:catmodel.MAX_TEXT] for r, _ in val]))

    thresholds, val_f1 = [], {}
    for j, c in enumerate(CLASSES):
        g = np.array([c in t for _, t in val])
        best = (-1.0, 0.5)
        for th in THRESHOLD_GRID:
            p = Pv[:, j] >= th
            tp, fp, fn = int((p & g).sum()), int((p & ~g).sum()), int((~p & g).sum())
            best = max(best, (2 * tp / max(1, 2 * tp + fp + fn), th))
        thresholds.append(best[1])
        val_f1[c] = round(best[0], 3)

    coef = np.vstack([e.coef_[0] for e in clf.estimators_])          # classes x features
    inter = [float(e.intercept_[0]) for e in clf.estimators_]
    terms = {t: [round(float(vec.idf_[i]), 4), *(int(round(w * SCALE)) for w in coef[:, i])]
             for t, i in vec.vocabulary_.items()}
    model = {"format": catmodel.FORMAT, "classes": CLASSES, "thresholds": thresholds,
             "intercepts": [round(b, 5) for b in inter], "scale": SCALE, "terms": dict(sorted(terms.items())),
             "trained_on": f"{len(fit)} vulnerabilities (fit), thresholds on {len(val)} (validation)",
             "validation_f1_per_class": val_f1}
    raw = json.dumps(model, separators=(",", ":"), ensure_ascii=False).encode()

    # parity: the pure-Python scorer must match scikit-learn on validation items
    m = catmodel.parse(raw, [r.tag for r in tagging.rules().categories])
    sample = [r for r, _ in val[:: max(1, len(val) // 500)]]
    Ps = clf.predict_proba(vec.transform([text(r)[:catmodel.MAX_TEXT] for r in sample]))
    diff = max(abs(p - q) for i, r in enumerate(sample) for p, q in zip(m.probabilities(text(r)), Ps[i]))
    agree = np.mean([set(m.tags(text(r))) == {c for j, c in enumerate(CLASSES) if Ps[i, j] >= thresholds[j]}
                     for i, r in enumerate(sample)])
    if diff > 0.01 or agree < 0.99:
        raise SystemExit(f"pure-Python scorer differs from scikit-learn: max diff {diff:.4f}, same tags {agree:.3f}")

    a.out.write_bytes(raw)
    print(json.dumps({"file": str(a.out), "bytes": len(raw), "terms": len(terms), "fit": len(fit), "validation": len(val),
                      "thresholds": dict(zip(CLASSES, thresholds)), "validation_f1": val_f1,
                      "parity_max_prob_diff": round(diff, 5), "parity_same_tags": round(float(agree), 3)}, indent=2))


if __name__ == "__main__":
    main()
