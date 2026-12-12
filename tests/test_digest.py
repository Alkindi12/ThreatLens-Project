"""Email digest (Stage 5): settings safety, choosing, escaping, state, sending. No network."""
import json
import os
import smtplib
from datetime import datetime, timedelta, timezone

import pytest

from threatlens import digest
from threatlens.digest import DigestError

NOW = datetime(2026, 11, 27, 8, 0, tzinfo=timezone.utc)
PW = "app-password-123456"  # pragma: allowlist secret (test value)
GOOD = """
[mail]
host = "smtp.example.org"
port = 465
user = "me@example.org"
password_env = "TL_PW"  # pragma: allowlist secret (a variable name)
from = "me@example.org"
to = ["me@example.org"]

[digest]
rhythm = "daily"
view = "critical"
max_items = 2
site_url = "https://owner.github.io/threatlens"
"""
ENV = {"TL_PW": PW}


def write_cfg(tmp_path, text=GOOD, mode=0o600):
    p = tmp_path / "digest.toml"
    p.write_text(text)
    os.chmod(p, mode)
    return p


def card(n, *, hours_ago=2, sev="critical", exploited=False, since=None, **kw):
    published = (NOW - timedelta(hours=hours_ago)).isoformat().replace("+00:00", "Z")
    c = {"id": f"cve:CVE-2026-{n:05d}", "type": "vulnerability", "title": f"Flaw {n}", "ids": [f"CVE-2026-{n:05d}"],
         "published": published, "changed": published, "note": None, "sev": sev, "score": 9.0,
         "exploited": exploited, "epss": None, "vendors": ["Acme"], "products": ["Widget"], "platforms": [],
         "categories": [], "sources": ["nvd"], "month": published[:7]}
    if since:
        c["exploited_since"] = since
    c.update(kw)
    return c


def site(tmp_path, cards, full=()):
    d = tmp_path / "data"
    (d / "months").mkdir(parents=True)
    (d / "index.json").write_text(json.dumps({"items": cards}))
    (d / "months" / "2026-11.json").write_text(json.dumps({"items": list(full)}))
    return d


class Sent(list):
    def __call__(self, s, msg):
        self.append(msg)


# --- settings -------------------------------------------------------------------

def test_settings_ok_and_password_not_in_repr(tmp_path):
    s = digest.load_settings(write_cfg(tmp_path), ENV)
    assert s.port == 465 and s.to == ["me@example.org"] and s.site_url == "https://owner.github.io/threatlens/"
    assert PW not in repr(s)


def test_readable_settings_file_is_refused(tmp_path):
    with pytest.raises(DigestError, match="chmod 600"):
        digest.load_settings(write_cfg(tmp_path, mode=0o644), ENV)


@pytest.mark.parametrize("change, message", [
    (("port = 465", "port = 25"), "never sent unencrypted"),
    (('password_env = "TL_PW"', 'password_env = "NOPE"'), "no mail password"),  # pragma: allowlist secret (variable names)
    (('to = ["me@example.org"]', 'to = ["a@b.org\\r\\nBcc: x@y.org"]'), "single email address"),
    (('to = ["me@example.org"]', 'to = ["a@b.org, c@d.org"]'), "single email address"),
    (('rhythm = "daily"', 'rhythm = "hourly"'), "rhythm"),
    (('view = "critical"', 'view = "watchlist"'), "watchlist is empty"),
    (('host = "smtp.example.org"', 'host = "smtp.example.org:25"'), "host name"),
])
def test_bad_settings(tmp_path, change, message):
    with pytest.raises(DigestError, match=message):
        digest.load_settings(write_cfg(tmp_path, GOOD.replace(*change)), ENV)


# --- choosing ---------------------------------------------------------------------

def test_choose_new_critical_most_relevant_first(tmp_path):
    s = digest.load_settings(write_cfg(tmp_path), ENV)
    cards = [card(1), card(2, exploited=True), card(3, sev="medium"), card(4, hours_ago=30),
             card(5, sev="medium", exploited=True, hours_ago=24 * 400, since="2026-11-27")]
    got = [c["id"][-1] for c in digest.choose(cards, s, since=NOW - timedelta(days=1), sent={"cve:CVE-2026-00001"})]
    assert got == ["2", "5"]          # exploited first; old CVE counts from its KEV date; sent / old / medium left out


def test_watchlist_and_alert(tmp_path):
    s = digest.load_settings(write_cfg(tmp_path, GOOD.replace('view = "critical"', 'view = "watchlist"\nwatchlist = ["widget"]')), ENV)
    assert digest.matches(card(1, sev="low"), s) and not digest.matches(card(2, products=["Other"], vendors=["X"]), s)
    s.rhythm = "alert"
    assert digest.matches(card(3, exploited=True), s) and not digest.matches(card(4), s)


def test_subject():
    assert digest.subject([card(1), card(2, exploited=True)], 2, "daily") == "ThreatLens: 2 critical, 1 exploited today"
    assert digest.subject([card(1, sev="high")], 1, "weekly") == "ThreatLens: 1 new this week"
    assert digest.subject([card(1, exploited=True)], 1, "alert") == "ThreatLens alert: 1 critical exploited"


# --- writing ----------------------------------------------------------------------

def test_email_escapes_source_text_and_keeps_only_safe_links(tmp_path):
    s = digest.load_settings(write_cfg(tmp_path), ENV)
    evil = card(1, title='<img src=x onerror=alert(1)> "quoted" & more')
    full = {evil["id"]: {"id": evil["id"], "links": [{"url": "javascript:alert(1)"}, {"url": 'https://x.org/a"onmouseover="y'},
                                                     {"url": "https://vendor.example/advisory"}],
                         "explanation": {"what_happened": "<script>bad()</script> A flaw.", "what_to_do": "Update."}}}
    text, page = digest.render(digest.entries([evil], full, s.site_url), total=3, s=s)
    assert "<img" not in page and "<script" not in page and "&lt;img" in page
    assert 'href="https://vendor.example/advisory"' in page and "javascript:" not in page and "onmouseover" not in page
    assert "2 more matches" in text and "AI summaries are machine-written" in text
    assert "A flaw. Update." in text


# --- a whole pass -------------------------------------------------------------------

def test_run_sends_once_then_remembers(tmp_path):
    cfg = write_cfg(tmp_path)
    data = site(tmp_path, [card(1), card(2), card(3)], full=[{"id": "cve:CVE-2026-00001", "links": [], "explanation": None}])
    sent = Sent()
    out = digest.run(data, cfg, now=NOW, env=ENV, sender=sent)
    assert out == "sent 2 of 3 items to 1 address(es)" and len(sent) == 1
    msg = sent[0]
    assert msg["Subject"] == "ThreatLens: 3 critical today" and msg["To"] == "me@example.org"
    assert msg.get_body(("html",)) is not None
    state = json.loads((tmp_path / "digest-state.json").read_text())
    assert len(state["sent"]) == 3 and oct(os.stat(tmp_path / "digest-state.json").st_mode & 0o777) == "0o600"
    assert digest.run(data, cfg, now=NOW + timedelta(hours=1), env=ENV, sender=sent).startswith("not due")
    later = digest.run(data, cfg, now=NOW + timedelta(days=1), env=ENV, sender=sent)
    assert later == "nothing new matches: no email" and len(sent) == 1


def test_dry_run_and_test_send_nothing_and_keep_no_state(tmp_path):
    cfg = write_cfg(tmp_path)
    data = site(tmp_path, [card(1)])
    sent = Sent()
    assert "Subject: ThreatLens" in digest.run(data, cfg, now=NOW, env=ENV, dry_run=True, sender=sent)
    assert digest.run(data, cfg, now=NOW, env=ENV, test=True, dry_run=True, sender=sent).startswith("test email built")
    assert not sent and not (tmp_path / "digest-state.json").exists()
    assert digest.run(data, cfg, now=NOW, env=ENV, test=True, sender=sent).startswith("test email sent") and len(sent) == 1


# --- sending ----------------------------------------------------------------------

class FakeSMTP:
    instances = []

    def __init__(self, host, port, **kw):
        self.host, self.port, self.kw, self.calls = host, port, kw, []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user))
        if password == "wrong":  # pragma: allowlist secret (test value)
            raise smtplib.SMTPAuthenticationError(535, f"bad credentials for {password}".encode())

    def send_message(self, msg):
        self.calls.append("send")


def test_send_uses_tls_and_never_shows_the_password(tmp_path, monkeypatch):
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    s = digest.load_settings(write_cfg(tmp_path), ENV)
    msg = digest.build_message(s, "t", "x", None)
    digest.send(s, msg)
    assert FakeSMTP.instances[-1].kw.get("context") is not None and FakeSMTP.instances[-1].calls[-1] == "send"
    s.port = 587
    digest.send(s, msg)
    assert FakeSMTP.instances[-1].calls[0] == "starttls"
    s.password = "wrong"  # pragma: allowlist secret (test value)
    with pytest.raises(DigestError) as e:
        digest.send(s, msg)
    assert "wrong" not in str(e.value) and "***" in str(e.value)


def test_rejected_login_says_so_and_password_is_trimmed(tmp_path, monkeypatch):
    class Closing(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
    monkeypatch.setattr(smtplib, "SMTP_SSL", Closing)
    s = digest.load_settings(write_cfg(tmp_path), ENV)
    with pytest.raises(DigestError, match="rejected the login") as e:
        digest.send(s, digest.build_message(s, "t", "x", None))
    assert s.password not in str(e.value)
    padded = digest.settings_from_env({**AENV, "THREATLENS_SMTP_PASSWORD": f" {PW} \n", "THREATLENS_SMTP_USER": " me@example.org "})
    assert padded.password == PW and padded.user == "me@example.org"
    with pytest.raises(DigestError, match="no mail password"):
        digest.settings_from_env({**AENV, "THREATLENS_SMTP_PASSWORD": "  \n"})


# --- GitHub Actions: settings from the environment, weekly summary -------------------

AENV = {"THREATLENS_SMTP_HOST": "smtp.gmail.com", "THREATLENS_SMTP_PORT": "465", "THREATLENS_SMTP_USER": "me@example.org",
        "THREATLENS_SMTP_PASSWORD": PW, "THREATLENS_DIGEST_TO": "me@example.org other@example.org"}


def test_settings_from_env():
    s = digest.settings_from_env(AENV)
    assert s.rhythm == "weekly" and s.to == ["me@example.org", "other@example.org"] and s.sender == "me@example.org"
    with pytest.raises(DigestError, match="single email"):
        digest.settings_from_env({**AENV, "THREATLENS_DIGEST_TO": 'a@b.org"\nhost = "evil'})
    with pytest.raises(DigestError):
        digest.settings_from_env({**AENV, "THREATLENS_SMTP_HOST": 'x"\n[mail]\nhost = "y'})
    with pytest.raises(DigestError, match="no mail password"):
        digest.settings_from_env({**AENV, "THREATLENS_SMTP_PASSWORD": ""})


def test_weekly_from_env_quiet_week_sends_nothing(tmp_path):
    data = site(tmp_path, [card(1), card(2)])          # critical, but nothing exploited/breach/story
    sent = Sent()
    out = digest.run(data, None, now=NOW, env=AENV, sender=sent)
    assert out.startswith("nothing interesting this week") and not sent


def test_weekly_from_env_sends_when_something_was_exploited(tmp_path):
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    sent = Sent()
    out = digest.run(data, None, now=NOW, env=AENV, sender=sent)
    assert out.startswith("weekly summary sent to 2 address(es)") and len(sent) == 1
    assert "1 newly exploited" in sent[0]["Subject"]


def test_test_from_env_sends_the_weekly_design_marked_test(tmp_path):
    data = site(tmp_path, [card(1, exploited=True, since="2026-11-26")])
    sent = Sent()
    out = digest.run(data, None, now=NOW, env=AENV, test=True, sender=sent)
    assert out.startswith("weekly summary sent") and len(sent) == 1
    assert sent[0]["Subject"].startswith("[TEST] ThreatLens week")


def test_test_from_env_quiet_week_falls_back_to_the_short_test(tmp_path):
    data = site(tmp_path, [card(1)])
    sent = Sent()
    out = digest.run(data, None, now=NOW, env=AENV, test=True, sender=sent)
    assert out.startswith("test email sent") and sent[0]["Subject"] == "ThreatLens: test email"
