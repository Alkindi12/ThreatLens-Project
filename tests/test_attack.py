"""ATT&CK (step 12): the committed lookup, the generator script, technique ids from CISA advisory pages."""
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx

from threatlens import attack, db, http
from threatlens.collectors.news import COLLECTORS
from threatlens.model import item_id

ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)
ADV = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a"


def load_script():
    spec = importlib.util.spec_from_file_location("attack_lookup", ROOT / "scripts" / "attack_lookup.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_lookup_carries_mitre_notice_and_techniques():
    data = attack.lookup()
    assert data["copyright"].startswith("© ") and "The MITRE Corporation" in data["copyright"]
    assert "reproduce MITRE's copyright designation and this license" in data["licence"]
    assert len(data["techniques"]) > 500
    assert data["techniques"]["T1190"] == {"name": "Exploit Public-Facing Application", "tactics": ["Initial Access"]}


def test_ids_in_and_describe():
    text = "Actors used T1190 and T1059.001 (twice: T1190); not XT1105, T9999 or T1059.999-x."
    assert attack.ids_in(text) == ["T1190", "T1059.001"]
    assert attack.ids_in("") == [] and attack.ids_in(None) == []
    got = attack.describe(["T1190", "T0000", 5])
    assert got == [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["Initial Access"]}]


def test_generator_builds_from_a_bundle(tmp_path):
    mod = load_script()
    objs = [{"type": "x-mitre-tactic", "x_mitre_shortname": "initial-access", "name": "Initial Access"},
            {"type": "x-mitre-collection", "x_mitre_version": "20.1"}]
    for i in range(120):
        objs.append({"type": "attack-pattern", "name": f"Tech {i}", "modified": "2026-11-05T00:00:00Z",
                     "external_references": [{"source_name": "mitre-attack", "external_id": f"T1{i:03d}"}],
                     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]})
    objs.append({"type": "attack-pattern", "revoked": True, "name": "Old",
                 "external_references": [{"source_name": "mitre-attack", "external_id": "T1999"}]})
    src = tmp_path / "bundle.json"
    src.write_text(json.dumps({"objects": objs}))
    out = tmp_path / "out.json"
    assert mod.main(["--from", str(src), "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["attack_version"] == "20.1" and data["modified"] == "2026-11-05" and "2026 The MITRE" in data["copyright"]
    assert len(data["techniques"]) == 120 and "T1999" not in data["techniques"]
    assert data["techniques"]["T1000"] == {"name": "Tech 0", "tactics": ["Initial Access"]}


def test_generator_refuses_a_wrong_file(tmp_path):
    mod = load_script()
    src = tmp_path / "bundle.json"
    src.write_text(json.dumps({"objects": []}))
    try:
        mod.main(["--from", str(src), "--out", str(tmp_path / "x.json")])
    except SystemExit as exc:
        assert "not an ATT&CK" in str(exc)
    else:
        raise AssertionError("expected SystemExit")


class Site:
    def __init__(self, page: str | int = "<table><tr><td>T1190</td><td>T1059.001</td><td>T9999</td></tr></table>"):
        self.page, self.page_reads = page, 0
        self.feed = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>'
            f'<item><title>Joint advisory</title><link>{ADV}</link><description>Executive Summary Actors exploit '
            'CVE-2026-1111.</description><pubDate>Tue, 17 Nov 2026 10:00:00 +0000</pubDate></item>'
            '<item><title>Elsewhere</title><link>https://evil.example/aa26-1</link><description>x</description>'
            '<pubDate>Tue, 17 Nov 2026 10:00:00 +0000</pubDate></item>'
            '</channel></rss>').encode()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".xml"):
            return httpx.Response(200, content=self.feed)
        assert request.url.host == "www.cisa.gov", "only CISA pages are read"
        self.page_reads += 1
        return httpx.Response(self.page) if isinstance(self.page, int) else httpx.Response(200, text=self.page)


def run(conn, site, now=T0):
    c = COLLECTORS["cisa_advisories"](http=http.client(transport=httpx.MockTransport(site)))
    return c.run(conn, now=now, force=True)


def test_cisa_advisory_gets_techniques_from_its_page_once(conn):
    site = Site()
    report = run(conn, site)
    assert report.status == "ok", report.error
    row = conn.execute("SELECT extra FROM items WHERE id = %s", (item_id(url=ADV),)).fetchone()
    assert row["extra"]["attack_techniques"] == [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": ["Initial Access"]},
        {"id": "T1059.001", "name": "PowerShell", "tactics": ["Execution"]}]
    other = conn.execute("SELECT extra FROM items WHERE id = %s", (item_id(url="https://evil.example/aa26-1"),)).fetchone()
    assert "attack_techniques" not in other["extra"]
    assert site.page_reads == 1
    again = run(conn, site)
    assert again.status == "ok" and site.page_reads == 1 and again.updated == 0, "read once, then remembered"
    assert db.get_source_state(conn, "cisa_advisories")["cursor"]["attack_pages"] == {ADV: ["T1190", "T1059.001"]}


def test_unreadable_page_is_retried_and_does_not_block_the_item(conn):
    site = Site(page=503)
    report = run(conn, site)
    assert report.status == "ok" and report.info["attack_pages_missing"]
    row = conn.execute("SELECT extra FROM items WHERE id = %s", (item_id(url=ADV),)).fetchone()
    assert "attack_techniques" not in row["extra"]
    site.page = "T1190"
    assert run(conn, site).status == "ok"
    row = conn.execute("SELECT extra FROM items WHERE id = %s", (item_id(url=ADV),)).fetchone()
    assert [t["id"] for t in row["extra"]["attack_techniques"]] == ["T1190"]
