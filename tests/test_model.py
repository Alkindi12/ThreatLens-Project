from datetime import datetime, timezone

import pytest

from threatlens.model import Item, ItemType, SeverityLabel, canonical_url, item_id, severity_label_for


def test_cve_ids_merge_sources():
    assert item_id(cve="cve-2026-12345") == "cve:CVE-2026-12345"
    assert item_id(cve="CVE-2026-12345") == item_id(cve=" CVE-2026-12345 ")


def test_advisory_id():
    assert item_id(advisory="RHSA-2026:1234") == "advisory:RHSA-2026:1234"
    assert item_id(advisory="MSRC-2026-Nov") == "advisory:MSRC-2026-NOV"
    assert item_id(advisory="MSRC-2017-May-B") == "advisory:MSRC-2017-MAY-B"
    with pytest.raises(ValueError):
        item_id(advisory="MS-2026-1")


def test_url_id_is_stable_across_tracking_noise():
    a = item_id(url="https://Example.com/story/?utm_source=x#top")
    b = item_id(url="https://example.com/story")
    assert a == b and a.startswith("url:") and len(a) == 4 + 16


def test_item_id_needs_exactly_one_key():
    with pytest.raises(ValueError):
        item_id()
    with pytest.raises(ValueError):
        item_id(cve="CVE-2026-1", url="https://x")


def test_canonical_url_keeps_real_query():
    assert canonical_url("HTTPS://A.b/p/?id=5&utm_medium=rss") == "https://a.b/p?id=5"


def test_canonical_url_drops_only_whole_tracking_names():
    assert canonical_url("https://a.b/p?ref=rss&fbclid=1&ref_src=tw") == "https://a.b/p"
    assert canonical_url("https://a.b/p?reference=CVE-1&refid=9") == "https://a.b/p?reference=CVE-1&refid=9"
    assert item_id(url="https://a.b/p?refid=1") != item_id(url="https://a.b/p?refid=2"), "two pages, two items"


def test_severity_bands():
    assert severity_label_for(None) == SeverityLabel.UNRATED
    assert severity_label_for(9.8) == SeverityLabel.CRITICAL
    assert severity_label_for(7.0) == SeverityLabel.HIGH
    assert severity_label_for(4.0) == SeverityLabel.MEDIUM
    assert severity_label_for(0.1) == SeverityLabel.LOW
    assert severity_label_for(0.0) == SeverityLabel.UNRATED


def test_item_validation_and_cleanup():
    it = Item(
        id="cve:CVE-2026-1", type=ItemType.VULNERABILITY, title="t",
        published_at=datetime(2026, 11, 15, 9, 20),  # naive → UTC
        products=[" Windows ", "Windows", "", "Linux"],
    )
    assert it.published_at.tzinfo is timezone.utc
    assert it.products == ["Windows", "Linux"]
    with pytest.raises(ValueError):
        Item(id="x", type=ItemType.NEWS, title="t", published_at=datetime.now(timezone.utc), severity_score=11)
    with pytest.raises(ValueError):
        Item(id="x", type=ItemType.NEWS, title="t", published_at=datetime.now(timezone.utc), exploit_probability=1.5)


def test_nul_characters_are_removed_everywhere():
    """Pentest TL-2026-04: PostgreSQL refuses NUL in text and jsonb; one such record sank a whole batch."""
    from datetime import datetime, timezone

    from threatlens.model import Item, ItemType, SourceRef, item_id
    t = datetime(2026, 11, 24, tzinfo=timezone.utc)
    it = Item(id=item_id(cve="CVE-2026-00001"), type=ItemType.VULNERABILITY, title="be\x00fore", summary="s\x00",
              identifiers=["CVE-2026-00001", "\x00"], published_at=t, vendors=["V\x00"],
              sources=[SourceRef(source="nvd\x00", url="https://a.example/\x00x", fetched_at=t)],
              extra={"k\x00": ["a\x00", {"n": "b\x00"}]})
    assert it.title == "before" and it.summary == "s" and it.identifiers == ["CVE-2026-00001"] and it.vendors == ["V"]
    assert it.sources[0].source == "nvd" and it.sources[0].url == "https://a.example/x"
    assert it.extra == {"k": ["a", {"n": "b"}]}
    assert "\x00" not in it.model_dump_json()
