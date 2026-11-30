"""Stage 3 category model: the shipped file, the safe loader and how apply() uses it."""
import json
import math
import pickle

import pytest

from threatlens import tagging
from threatlens.tagging import catmodel

TAGS = [r.tag for r in tagging.rules().categories]


def tiny(**over):
    d = {"format": catmodel.FORMAT, "classes": ["Injection", "Denial of service"], "thresholds": [0.5, 0.5],
         "intercepts": [-1.0, -1.0], "scale": 1000.0,
         "terms": {"sql": [1.0, 4000, -1000], "sql injection": [2.0, 6000, 0], "crash": [1.5, 0, 5000]}}
    d.update(over)
    return json.dumps(d).encode()


def test_shipped_model_loads_and_is_small():
    m = catmodel.load()
    assert m is not None, "data/category-model.json must ship with the package"
    assert set(m.classes) <= set(TAGS) and len(m.terms) <= catmodel.MAX_TERMS
    assert catmodel.PATH.stat().st_size < catmodel.MAX_BYTES
    assert all(0 < t < 1 for t in m.thresholds)


def test_shipped_model_tags_obvious_cases():
    def tags(title, summary):
        return tagging.model_categories(type_="vulnerability", title=title, summary=summary, vendors=[])
    assert "Cross-site scripting" in tags("Stored XSS in plugin", "allows stored cross-site scripting via a parameter")
    assert "Injection" in tags("SQL injection in login", "allows SQL injection through the username field")
    assert tagging.model_categories(type_="news", title="SQL injection wave", summary="", vendors=[]) == []


def test_scoring_matches_the_tfidf_and_logistic_maths():
    m = catmodel.parse(tiny(), TAGS)
    # tokens: sql, injection -> grams in vocab: "sql" (tf 1), "sql injection" (tf 1); norm over idf values 1 and 2
    norm = math.sqrt(1.0 ** 2 + 2.0 ** 2)
    z_inj = -1.0 + (1.0 / norm) * 4.0 + (2.0 / norm) * 6.0
    z_dos = -1.0 + (1.0 / norm) * -1.0
    p = m.probabilities("SQL injection")
    assert p[0] == pytest.approx(1 / (1 + math.exp(-z_inj))) and p[1] == pytest.approx(1 / (1 + math.exp(-z_dos)))
    assert m.tags("SQL injection") == ["Injection"] and m.tags("nothing known here") == []
    assert m.tags("crash crash") == ["Denial of service"]


def test_model_text_matches_training():
    t = catmodel.model_text(type_="exploited_vulnerability", title="T", summary=None, vendors=["Palo Alto Networks", "x", "y", "z"])
    assert t == "T .  zztype_exploited_vulnerability zzvendor_palo_alto_networks zzvendor_x zzvendor_y"


@pytest.mark.parametrize("raw", [
    tiny(format="other"),
    tiny(classes=["Injection", "Not a category"]),
    tiny(classes=["Injection", "Injection"]),
    tiny(thresholds=[0.5, 1.5]),
    tiny(thresholds=[0.5]),
    tiny(intercepts=[True, 0.0]),
    tiny(scale=0),
    tiny(terms={"sql": [1.0, 1]}),
    tiny(terms={}),
    tiny(terms={"x": [1.0, 1, 1]}),
    tiny(terms={"sql": [1.0, float("nan"), 1]}).replace(b"NaN", b"NaN"),
    b"[]",
])
def test_parse_refuses_bad_files(raw):
    with pytest.raises((catmodel.ModelError, ValueError)):
        catmodel.parse(raw, TAGS)


def test_parse_refuses_oversized_file():
    with pytest.raises(catmodel.ModelError):
        catmodel.parse(b" " * (catmodel.MAX_BYTES + 1), TAGS)


def test_load_never_unpickles_and_turns_off_on_bad_files(tmp_path, caplog):
    evil = tmp_path / "pickle.json"
    evil.write_bytes(pickle.dumps({"format": catmodel.FORMAT}))
    broken = tmp_path / "broken.json"
    broken.write_bytes(tiny(classes=["Nope", "Injection"]))
    catmodel.load.cache_clear()
    try:
        assert catmodel.load(tmp_path / "missing.json") is None
        assert catmodel.load(evil) is None and catmodel.load(broken) is None
        assert "category model off" in caplog.text
    finally:
        catmodel.load.cache_clear()


def test_apply_adds_model_tags_only_to_vulnerabilities_and_never_removes(monkeypatch):
    from threatlens.model import Item
    m = catmodel.parse(tiny(), TAGS)
    monkeypatch.setattr(catmodel, "load", lambda path=catmodel.PATH: m)
    base = dict(id="cve:CVE-2026-1", title="Daemon crash crash", summary="", published_at="2026-11-25T00:00:00Z",
                sources=[{"source": "nvd", "url": "https://nvd.nist.gov/x", "fetched_at": "2026-11-25T00:00:00Z"}])
    vuln = tagging.apply(Item(type="vulnerability", categories=["Phishing"], **base))
    assert vuln.categories[0] == "Phishing" and "Denial of service" in vuln.categories
    news = tagging.apply(Item(type="news", **{**base, "id": "news:x"}))
    assert "Denial of service" not in news.categories


def test_without_a_model_the_rules_alone_tag(monkeypatch):
    monkeypatch.setattr(catmodel, "load", lambda path=catmodel.PATH: None)
    assert tagging.model_categories(type_="vulnerability", title="SQL injection", summary="", vendors=[]) == []


def test_model_text_drops_commit_hashes():
    t = catmodel.model_text(type_="vulnerability", title="fix", vendors=[],
                            summary="Fixes: commit c3edcc274c389816d434acadac07ee78eaf330c1 and deadbeef1; keep 2026 and cafe")
    assert "c3edcc27" not in t and "deadbeef1" not in t and "2026" in t and "cafe" in t
