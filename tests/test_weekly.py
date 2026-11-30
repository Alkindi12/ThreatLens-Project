"""Weekly summary (feature request 2026-11-27): interesting-only, correlation, escaping."""
from datetime import datetime, timedelta, timezone

from threatlens import weekly

END = datetime(2026, 11, 27, 13, 0, tzinfo=timezone.utc)


def card(cid, *, days_ago=2, type="vulnerability", sev="high", exploited=False, since=None, ids=None,
         sources=("nvd",), vendors=("Acme",), products=("Widget",), categories=(), epss=None, title=None):
    published = (END - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
    c = {"id": cid, "type": type, "title": title or f"Title {cid}", "ids": list(ids or [cid.split(":", 1)[1]]),
         "published": published, "changed": published, "note": None, "sev": sev, "score": 9.0,
         "exploited": exploited, "epss": epss, "vendors": list(vendors), "products": list(products),
         "platforms": [], "categories": list(categories), "sources": list(sources), "month": published[:7]}
    if since:
        c["exploited_since"] = since
    return c


def test_quiet_week_is_not_interesting():
    cards = [card(f"cve:CVE-2026-{i:05d}", sev="critical") for i in range(50)]   # many critical, nothing else
    w = weekly.analyse(cards, END)
    assert w.new == 50 and w.critical == 50 and not w.interesting


def test_only_this_weeks_vulnerabilities_count_as_newly_exploited_and_are_grouped():
    cards = [card("cve:CVE-2026-00001", days_ago=1, exploited=True, since="2026-11-25", vendors=["Mitel"],
                  products=["MiCollab"], title="Mitel MiCollab OS Command Injection Vulnerability"),
             card("cve:CVE-2026-00002", days_ago=2, exploited=True, since="2026-11-25", vendors=["Mitel"],
                  products=["MiCollab"], title="Mitel MiCollab XML Injection Vulnerability"),
             card("cve:CVE-2023-00003", days_ago=900, exploited=True, since="2026-11-25", vendors=["Danfoss"],
                  title="Danfoss old flaw"),                                       # old CVE, new in KEV: left out
             card("cve:CVE-2026-00004", days_ago=8, exploited=True, since="2026-11-25"),  # a day before the week
             card("cve:CVE-2026-00005", days_ago=2, exploited=True, since="2026-10-01")]  # exploited long ago
    w = weekly.analyse(cards, END)
    assert sorted(c["id"] for c in w.exploited) == ["cve:CVE-2026-00001", "cve:CVE-2026-00002"]
    groups = w.exploited_groups()
    assert len(groups) == 1 and len(groups[0]) == 2
    text, _ = weekly.render(w, {}, None)
    assert "Mitel MiCollab: 2 vulnerabilities exploited" in text and "Danfoss" not in text
    assert "OS Command Injection" in text and "XML Injection" in text


def test_old_exploited_alone_is_not_interesting():
    w = weekly.analyse([card("cve:CVE-2023-00009", days_ago=900, exploited=True, since="2026-11-26")], END)
    assert not w.exploited and not w.interesting


def test_fix_seen_for_exploited_cve_even_if_released_earlier():
    cve = card("cve:CVE-2026-00010", exploited=True, since="2026-11-26", sources=["cisa_kev"])
    fix = card("advisory:RHSA-1", days_ago=40, type="patch", sources=["redhat"], ids=["RHSA-1", "CVE-2026-00010"])
    w = weekly.analyse([cve, fix], END)
    assert w.fixed["cve:CVE-2026-00010"] == ["Red Hat", "1 fix release"]
    text, _ = weekly.render(w, {}, None)
    assert "Fix seen: 1 fix release, Red Hat" in text


def test_story_links_bulletin_record_and_fix_but_not_patch_floods():
    rec = card("cve:CVE-2026-00020", sev="critical")
    bull = card("news:certeu-1", type="news", sources=["cert_eu"], ids=["CVE-2026-00020"],
                title="CERT-EU: Critical Vulnerability in GitLab")
    fixes = [card(f"advisory:RHSA-{i}", type="patch", sources=["redhat"], ids=[f"RHSA-{i}", "CVE-2026-00020"])
             for i in range(3)]
    flood = [card(f"advisory:RHSA-9{i}", type="patch", sources=["redhat"], ids=[f"RHSA-9{i}", "CVE-2026-00099"])
             for i in range(30)] + [card("cve:CVE-2026-00099")]
    w = weekly.analyse([rec, bull, *fixes, *flood], END)
    assert [s.key for s in w.stories] == ["CVE-2026-00020"]          # the patch flood is no story
    assert w.stories[0].lead["id"] == "news:certeu-1"
    text, _ = weekly.render(w, {}, None)
    assert "3 fix releases (Red Hat)" in text and "Critical 9" in text


def test_vendors_count_vulnerabilities_not_patches_and_find_news():
    cards = [card(f"cve:CVE-2026-1{i:04d}", sev="critical", vendors=["Fortinet"]) for i in range(6)]
    cards += [card(f"advisory:X-{i}", type="patch", sev="critical", vendors=["Red Hat"]) for i in range(40)]
    cards.append(card("news:n1", type="news", sources=["ncsc"], ids=["n1"], title="Fortinet flaws under attack"))
    w = weekly.analyse(cards, END)
    assert [v[0] for v in w.vendors] == ["Fortinet"] and w.vendors[0][3] == ["Fortinet flaws under attack"]


def test_trend_against_previous_week_skips_patch_release():
    now = [card(f"cve:CVE-2026-2{i:04d}", categories=["Injection", "Patch release"]) for i in range(20)]
    before = [card(f"cve:CVE-2026-3{i:04d}", days_ago=10, categories=["Injection"]) for i in range(5)]
    w = weekly.analyse(now + before, END)
    assert w.trends == [("Injection", 20, 5)]


def test_breach_and_epss_make_it_interesting_and_subject():
    w = weekly.analyse([card("breach:b1", type="breach", sources=["hibp"], ids=["b1"], title="Shop data breach")], END)
    assert w.interesting and weekly.subject(w) == "ThreatLens week Nov 20–Nov 27: 1 breach"
    w = weekly.analyse([card("cve:CVE-2026-00030", sev="critical", epss=0.4)], END)
    assert w.interesting and weekly.subject(w).endswith(": 1 critical")


def test_html_escapes_source_text_and_bad_links():
    evil = card("breach:b2", type="breach", sources=["hibp"], ids=["b2"], title="<img src=x onerror=alert(1)> breach")
    full = {"breach:b2": {"links": [{"url": "javascript:alert(1)"}, {"url": "https://ok.example/b"}],
                          "explanation": {"what_happened": "<script>x()</script>"}}}
    w = weekly.analyse([evil], END)
    _, page = weekly.render(w, full, "https://owner.github.io/threatlens/")
    assert "<img" not in page and "<script" not in page and "javascript:" not in page
    assert 'href="https://ok.example/b"' in page and "#item=breach%3Ab2" in page


def test_same_product_listed_in_another_order_is_grouped():
    a = card("cve:CVE-2026-00011", days_ago=1, exploited=True, since="2026-11-25", vendors=["Drupal"],
             products=["Core", "Drupal core"], title="Drupal Core Remote Code Execution Vulnerability")
    b = card("cve:CVE-2026-00012", days_ago=1, exploited=True, since="2026-11-25", vendors=["drupal"],
             products=["Drupal core", "Core"], title="Drupal Core Improper Check Vulnerability")
    other = card("cve:CVE-2026-00013", days_ago=1, exploited=True, since="2026-11-25", vendors=["Drupal"],
                 products=["Webform"], title="Drupal Webform flaw")
    bare = [card(f"cve:CVE-2026-0002{i}", days_ago=1, exploited=True, since="2026-11-25", vendors=(), products=())
            for i in (1, 2)]
    groups = weekly.analyse([a, b, other, *bare], END).exploited_groups()
    assert sorted(len(g) for g in groups) == [1, 1, 1, 2]                     # no vendor/product: never grouped
    assert {c["id"] for g in groups if len(g) == 2 for c in g} == {a["id"], b["id"]}


def test_health_line_counts_runs_github_saw_fail():
    status = {"history": {"days": [{"day": "2026-11-26", "runs": 48, "ok": 48}]}, "github_runs": {"total": 49, "failed": 1}}
    assert weekly.health(status, END) == ("System: 48 of 48 update runs fully OK this week; "
                                          "GitHub Actions: 1 of 49 update runs failed.")
    status["github_runs"] = {"total": 48, "failed": 0}
    assert weekly.health(status, END) == "System: 48 of 48 update runs fully OK this week."
    status["github_runs"] = {"total": "x"}
    assert weekly.health(status, END) == "System: 48 of 48 update runs fully OK this week."


def test_health_line():
    status = {"history": {"days": [{"day": "2026-11-21", "runs": 48, "ok": 47}, {"day": "2026-11-26", "runs": 48, "ok": 48},
                                   {"day": "2026-11-01", "runs": 48, "ok": 0}]},
              "metrics": {"budget_share": {"Neon data out (est.)": 0.46, "Neon storage": 0.35}}}
    assert weekly.health(status, END) == "System: 95 of 96 update runs fully OK this week; highest free-plan use Neon data out (est.) 46 %."
    assert weekly.health(None, END) is None and weekly.health({"history": "x"}, END) is None


def test_reader_view_no_cve_numbers_severity_and_how_it_happened():
    c = card("cve:CVE-2026-04242", exploited=True, since="2026-11-26", sev="critical", title="Acme Widget Path Traversal Vulnerability")
    full = {c["id"]: {"links": [{"url": "https://vendor.example/a"}], "explanation": {
        "what_happened": "A flaw in Acme Widget lets attackers read files.",
        "how_it_works": "The download page does not check the file name, so ../ reaches other folders.",
        "who_is_affected": "x", "what_to_do": "y"}}}
    w = weekly.analyse([c], END)
    text, page = weekly.render(w, full, None)
    assert "CVE-2026-04242" not in text and "CVE-2026-04242" not in page
    assert "What happened: A flaw in Acme Widget" in text and "How it happened: The download page" in text
    assert "Attackers are already using this" in text and "CRITICAL 9" in page.upper()
    assert "#ffd23f" in page and ">TL<" in page and "ThreatLens" in page          # comic masthead with the logo
    full[c["id"]]["explanation"]["how_it_works"] = "Not yet disclosed."
    text, _ = weekly.render(w, full, None)
    assert "How it happened" not in text


def test_story_never_borrows_a_fix_releases_summary():
    bull = card("news:certeu-2", type="news", sources=["cert_eu"], ids=["CVE-2026-00040"], title="CERT-EU: GitLab flaw")
    fixes = [card(f"advisory:RHSA-7{i}", type="patch", sources=["redhat"], ids=[f"RHSA-7{i}", "CVE-2026-00040"],
                  exploited=True) for i in range(2)]
    full = {"advisory:RHSA-70": {"explanation": {"what_happened": "Ruby update for RHEL 9."}},
            "news:certeu-2": {"summary": "GitLab released fixes for a critical flaw that lets attackers run code."}}
    w = weekly.analyse([bull, *fixes], END)
    text, _ = weekly.render(w, full, None)
    assert "Ruby update" not in text and "From the source: GitLab released fixes" in text
