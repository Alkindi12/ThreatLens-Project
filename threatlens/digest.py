"""Email digest for your own copy (Stage 5, proposal section 9). Off unless you set it up.

    python -m threatlens.digest --data site/data --dry-run   # print the email; send nothing
    python -m threatlens.digest --data site/data --test      # send a short test email
    python -m threatlens.digest --data site/data             # send the digest if anything is new

It reads only the published feed files (index.json and month files), never the database.
Settings live in a TOML file that only you can read (default ~/.config/threatlens/digest.toml,
or $THREATLENS_DIGEST_CONFIG); a file other users can read is refused. Example:

    [mail]
    host = "smtp.example.org"
    port = 465                       # 465 = TLS from the start, 587 = STARTTLS; nothing else
    user = "me@example.org"
    password_env = "THREATLENS_SMTP_PASSWORD"   # or: password = "..."  # pragma: allowlist secret
    from = "me@example.org"
    to = ["me@example.org"]

    [digest]
    rhythm = "weekly"                # weekly summary (default) | daily | alert (critical exploited)
    view = "critical"                # all | critical (exploited or critical) | watchlist
    watchlist = ["Microsoft", "Cisco"]   # vendors or products, for view = "watchlist"
    max_items = 20
    site_url = "https://you.github.io/threatlens/"   # optional: links back to your page

What was already sent is remembered in digest-state.json next to the settings file. Nothing
matched = no email. Every value in the email comes from sources and is escaped; links are
the item's stored http(s) source links and your own page only.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import smtplib
import ssl
import stat
import sys
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote

from . import weekly
from .feeds import is_critical, site_url as _site_url_env
from .redact import redact

CONFIG_ENV = "THREATLENS_DIGEST_CONFIG"
DEFAULT_CONFIG = Path.home() / ".config" / "threatlens" / "digest.toml"
RHYTHMS = {"weekly": timedelta(days=7), "daily": timedelta(days=1), "alert": timedelta(days=2)}
VIEWS = ("all", "critical", "watchlist")
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unrated": 0}
SEV_TEXT = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "unrated": "NOT RATED"}
MAX_ITEMS_CAP = 100
KEEP_SENT = 2000


class DigestError(RuntimeError):
    """A setting is missing or unsafe; the message never holds the password."""


@dataclass
class Settings:
    host: str
    port: int
    user: str
    password: str = field(repr=False)
    sender: str
    to: list[str]
    rhythm: str = "daily"
    view: str = "critical"
    watchlist: list[str] = field(default_factory=list)
    max_items: int = 20
    site_url: str | None = None


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def _address(v: Any, what: str) -> str:
    s = str(v or "").strip()
    if not s or "@" not in s or any(c in s for c in "\r\n<>,; ") or len(s) > 254:
        raise DigestError(f"{what} is not a single email address")
    return s


def load_settings(path: Path, env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    if not path.is_file():
        raise DigestError(f"no settings file at {path} (see python -m threatlens.digest --help)")
    if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise DigestError(f"{path} can be read by other users; run: chmod 600 {path}")
    try:
        return _parse(path.read_text(encoding="utf-8"), env)
    except UnicodeDecodeError:
        raise DigestError(f"{path}: not UTF-8 text") from None


def _parse(text: str, env: Mapping[str, str]) -> Settings:
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise DigestError(f"settings are not valid TOML ({e})") from None
    mail, dig = raw.get("mail") or {}, raw.get("digest") or {}
    password = str(mail.get("password") or env.get(str(mail.get("password_env") or ""), "")).strip()
    if not password:
        raise DigestError("no mail password: set mail.password_env (an environment variable) or mail.password")
    try:
        port = int(mail.get("port", 465))
    except (TypeError, ValueError):
        raise DigestError("mail.port must be 465 or 587") from None
    if port not in (465, 587):
        raise DigestError("mail.port must be 465 (TLS) or 587 (STARTTLS): mail is never sent unencrypted")
    host = str(mail.get("host") or "").strip()
    if not host or any(c in host for c in "/ :@"):
        raise DigestError("mail.host must be a host name, for example smtp.example.org")
    to = mail.get("to") or []
    to = [to] if isinstance(to, str) else list(to)
    if not to or len(to) > 10:
        raise DigestError("mail.to must list 1 to 10 addresses")
    rhythm, view = str(dig.get("rhythm", "weekly")), str(dig.get("view", "critical"))
    if rhythm not in RHYTHMS:
        raise DigestError(f"digest.rhythm must be one of {', '.join(RHYTHMS)}")
    if view not in VIEWS:
        raise DigestError(f"digest.view must be one of {', '.join(VIEWS)}")
    watch = [str(w).strip() for w in (dig.get("watchlist") or []) if str(w).strip()][:200]
    if view == "watchlist" and not watch:
        raise DigestError("digest.view is watchlist but digest.watchlist is empty")
    try:
        max_items = max(1, min(MAX_ITEMS_CAP, int(dig.get("max_items", 20))))
    except (TypeError, ValueError):
        raise DigestError("digest.max_items must be a number") from None
    site = _site_url_env({"THREATLENS_SITE_URL": str(dig.get("site_url") or "")})
    return Settings(host=host, port=port, user=str(mail.get("user") or ""), password=str(password),
                    sender=_address(mail.get("from") or mail.get("user"), "mail.from"),
                    to=[_address(t, "mail.to") for t in to], rhythm=rhythm, view=view,
                    watchlist=watch, max_items=max_items, site_url=site)


def settings_from_env(env: Mapping[str, str]) -> Settings:
    """GitHub Actions: the same settings from secrets/variables, weekly summary only.

    THREATLENS_SMTP_HOST, THREATLENS_SMTP_PORT (465/587), THREATLENS_SMTP_USER,
    THREATLENS_SMTP_PASSWORD, THREATLENS_DIGEST_FROM (default: the user), THREATLENS_DIGEST_TO
    (one address, or several separated by spaces), THREATLENS_SITE_URL (optional).
    """
    def esc(v: str) -> str:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    to = (env.get("THREATLENS_DIGEST_TO") or "").split()
    user = (env.get("THREATLENS_SMTP_USER") or "").strip()
    text = ("[mail]\n"
            f"host = {esc((env.get('THREATLENS_SMTP_HOST') or '').strip())}\n"
            f"port = {esc((env.get('THREATLENS_SMTP_PORT') or '465').strip())}\n"
            f"user = {esc(user)}\n"
            'password_env = "THREATLENS_SMTP_PASSWORD"\n'  # pragma: allowlist secret (a variable name)
            f"from = {esc((env.get('THREATLENS_DIGEST_FROM') or user).strip())}\n"
            f"to = [{', '.join(esc(t) for t in to)}]\n"
            "[digest]\nrhythm = \"weekly\"\n"
            f"site_url = {esc((env.get('THREATLENS_SITE_URL') or '').strip())}\n")
    return _parse(text, env)


# ---------------------------------------------------------------------------
# Choosing and writing (pure; tested in tests/test_digest.py)
# ---------------------------------------------------------------------------


def _ts(v: str) -> datetime:
    v = v if "T" in v else v + "T00:00:00Z"
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def when(card: Mapping[str, Any]) -> datetime:
    """When the card became worth telling: published, or added to KEV if later."""
    t = _ts(card["published"])
    if card.get("exploited_since"):
        try:
            t = max(t, _ts(card["exploited_since"]))
        except ValueError:
            pass
    return t


def matches(card: Mapping[str, Any], s: Settings) -> bool:
    if s.rhythm == "alert":
        return bool(card.get("exploited")) and card.get("sev") == "critical"
    if s.view == "critical":
        return is_critical(card)
    if s.view == "watchlist":
        names = {str(n).casefold() for n in (card.get("vendors") or []) + (card.get("products") or [])}
        return any(w.casefold() in names for w in s.watchlist)
    return True


def relevance(card: Mapping[str, Any]) -> tuple:
    return (bool(card.get("exploited")), SEV_RANK.get(card.get("sev"), 0), card.get("score") or 0,
            card.get("epss") or 0, card["id"])


def choose(cards: list[Mapping[str, Any]], s: Settings, *, since: datetime, sent: set[str]) -> list[Mapping[str, Any]]:
    """New matching cards since `since` that were not sent before, most relevant first."""
    new = [c for c in cards if c["id"] not in sent and when(c) > since and matches(c, s)]
    new.sort(key=relevance, reverse=True)
    return new


def subject(chosen: list[Mapping[str, Any]], total: int, rhythm: str) -> str:
    crit = sum(c.get("sev") == "critical" for c in chosen)
    exp = sum(bool(c.get("exploited")) for c in chosen)
    period = {"daily": "today", "weekly": "this week", "alert": ""}[rhythm]
    bits = [f"{crit} critical"] if crit else []
    if exp:
        bits.append(f"{exp} exploited")
    if rhythm == "alert":
        return f"ThreatLens alert: {total} critical exploited"
    if total > crit:
        bits.append(f"{total} new")
    return "ThreatLens: " + ", ".join(bits) + f" {period}"


def _oneline(v: Any, limit: int) -> str:
    s = " ".join(str(v or "").split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _two_lines(item: Mapping[str, Any] | None) -> str | None:
    e = (item or {}).get("explanation") or {}
    parts = [e.get("what_happened"), e.get("what_to_do")]
    text = " ".join(p for p in parts if p and p != "Not yet disclosed.")
    return _oneline(text, 280) if text else None


def _source_link(item: Mapping[str, Any] | None) -> str | None:
    for link in (item or {}).get("links") or []:
        url = str(link.get("url") or "")
        if url.lower().startswith(("https://", "http://")) and not any(c.isspace() or c in "<>\"'" for c in url):
            return url
    return None


def entries(chosen: list[Mapping[str, Any]], full: Mapping[str, Mapping[str, Any]], site: str | None) -> list[dict[str, Any]]:
    out = []
    for c in chosen:
        item = full.get(c["id"])
        out.append({
            "sev": SEV_TEXT.get(c.get("sev"), "NOT RATED") + (" · EXPLOITED" if c.get("exploited") else ""),
            "title": _oneline(c.get("title"), 200), "ids": ", ".join(map(str, (c.get("ids") or [])[:3])),
            "ai": _two_lines(item), "source": _source_link(item),
            "page": f"{site}#item={quote(c['id'], safe='')}" if site else None,
        })
    return out


def render(rows: list[dict[str, Any]], *, total: int, s: Settings) -> tuple[str, str]:
    """(plain text, HTML). All values escaped in the HTML; the HTML loads nothing."""
    more = total - len(rows)
    off = "To stop these emails, remove or rename your digest settings file on the computer that sends them."
    lines, cells = [], []
    for r in rows:
        lines.append(f"[{r['sev']}] {r['title']}" + (f" ({r['ids']})" if r["ids"] else ""))
        if r["ai"]:
            lines.append(f"    AI summary: {r['ai']}")
        for label, url in (("Source", r["source"]), ("Details", r["page"])):
            if url:
                lines.append(f"    {label}: {url}")
        lines.append("")
        h = [f"<p style=\"margin:0 0 14px\"><b>[{html.escape(r['sev'])}]</b> {html.escape(r['title'])}"]
        if r["ids"]:
            h.append(f" <span style=\"color:#666\">({html.escape(r['ids'])})</span>")
        if r["ai"]:
            h.append(f"<br><i>AI summary:</i> {html.escape(r['ai'])}")
        links = [f"<a href=\"{html.escape(u, quote=True)}\">{label}</a>" for label, u in
                 (("Source", r["source"]), ("Details", r["page"])) if u]
        if links:
            h.append("<br>" + " · ".join(links))
        cells.append("".join(h) + "</p>")
    tail = []
    if more > 0:
        tail.append(f"{more} more match{'es' if more != 1 else ''}" + (f": {s.site_url}" if s.site_url else " on your page."))
    tail.append("AI summaries are machine-written: check the source before acting.")
    tail.append(off)
    text = "\n".join(lines + tail) + "\n"
    page = "".join(cells) + "".join(f"<p style=\"color:#666;font-size:12px\">{html.escape(t)}</p>" for t in tail)
    return text, f"<!doctype html><html><body style=\"font-family:sans-serif;max-width:680px\">{page}</body></html>"


def build_message(s: Settings, subj: str, text: str, page: str | None) -> EmailMessage:
    m = EmailMessage()
    m["Subject"] = subj
    m["From"] = s.sender
    m["To"] = ", ".join(s.to)
    m["Date"] = formatdate(usegmt=True)
    m["Message-ID"] = make_msgid(domain=s.sender.rsplit("@", 1)[1])
    m["Auto-Submitted"] = "auto-generated"
    m.set_content(text)
    if page:
        m.add_alternative(page, subtype="html")
    return m


# ---------------------------------------------------------------------------
# Files and sending
# ---------------------------------------------------------------------------


def load_cards(data: Path) -> list[dict[str, Any]]:
    p = data / "index.json"
    if not p.is_file():
        raise DigestError(f"no index.json in {data}: run python -m threatlens.publish --dir {data} first")
    return json.loads(p.read_text(encoding="utf-8"))["items"]


def load_full(data: Path, chosen: list[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """The chosen items' month-file entries (AI summary, source links). Reads only those months."""
    want: dict[str, set[str]] = {}
    for c in chosen:
        want.setdefault(str(c.get("month", "")), set()).add(c["id"])
    out = {}
    for month, ids in want.items():
        if not (len(month) == 7 and month[:4].isdigit() and month[4] == "-" and month[5:].isdigit()):
            continue
        p = data / "months" / f"{month}.json"
        if p.is_file():
            for it in json.loads(p.read_text(encoding="utf-8")).get("items", []):
                if it.get("id") in ids:
                    out[it["id"]] = it
    return out


def load_state(path: Path) -> dict[str, Any]:
    try:
        st = json.loads(path.read_text(encoding="utf-8"))
        return {"last_sent": st.get("last_sent"), "sent": list(st.get("sent") or [])[-KEEP_SENT:]}
    except (OSError, ValueError):
        return {"last_sent": None, "sent": []}


def save_state(path: Path, state: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def send(s: Settings, msg: EmailMessage, *, timeout: int = 30) -> None:
    ctx = ssl.create_default_context()

    def login(smtp: smtplib.SMTP) -> None:
        if not s.user:
            return
        try:
            smtp.login(s.user, s.password)
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPServerDisconnected) as e:
            # Gmail answers a wrong user/password pair by closing the connection.
            reply = redact(str(e)).replace(s.password, "***")[:160]
            raise DigestError("the mail server rejected the login (check that the user is the full address of the "
                              f"account that made the app password, and the password is that app password): {reply}") from None

    try:
        if s.port == 465:
            with smtplib.SMTP_SSL(s.host, s.port, context=ctx, timeout=timeout) as smtp:
                login(smtp)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(s.host, s.port, timeout=timeout) as smtp:
                smtp.starttls(context=ctx)
                login(smtp)
                smtp.send_message(msg)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        raise DigestError("sending failed: " + redact(str(e)).replace(s.password, "***")[:300]) from None


AI_FILE = "weekly-ai.json"
AI_TEXT_MAX = 1200


def load_ai(data: Path) -> tuple[str | None, dict[str, dict[str, str]]]:
    """The optional result of threatlens.weekly_ai: (overview, {item id: explanation}).
    Anything unexpected is left out, so a broken file never stops the email."""
    try:
        raw = json.loads((data / AI_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, {}
    if not isinstance(raw, dict) or raw.get("format") != 1:
        return None, {}
    ov = raw.get("overview")
    overview = ov if isinstance(ov, str) and 0 < len(ov) <= AI_TEXT_MAX else None
    exps: dict[str, dict[str, str]] = {}
    for cid, e in (raw.get("explanations") or {}).items() if isinstance(raw.get("explanations"), dict) else []:
        if isinstance(cid, str) and isinstance(e, dict) and all(
                isinstance(e.get(k), str) and len(e[k]) <= AI_TEXT_MAX for k in ("what_happened", "how_it_works")):
            exps[cid] = {k: str(v) for k, v in e.items() if isinstance(v, str) and len(v) <= AI_TEXT_MAX}
    return overview, exps


def run_weekly(data: Path, s: Settings, *, now: datetime, dry_run: bool = False, sender=send,
               tag: str = "") -> str:
    """The weekly summary: the 7 days before `now`; no email when nothing interesting happened."""
    w = weekly.analyse(load_cards(data), now)
    if not w.interesting:
        return f"nothing interesting this week ({w.new} new items, none exploited, no breach): no email"
    try:
        status = json.loads((data / "status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        status = None
    try:                  # GitHub's count of update runs, written by the digest workflow (optional)
        gh = json.loads((data / "update-runs.json").read_text(encoding="utf-8"))
        if isinstance(gh, dict) and isinstance(status, dict):
            status = {**status, "github_runs": gh}
    except (OSError, ValueError):
        pass
    full = load_full(data, weekly.ids_to_load(w))
    overview, explanations = load_ai(data)
    for cid, e in explanations.items():      # fill only gaps: a summary already in the files wins
        if not (full.get(cid) or {}).get("explanation"):
            full[cid] = {**full.get(cid, {}), "explanation": e}
    text, page = weekly.render(w, full, s.site_url, status, overview=overview)
    if dry_run:           # subject and text only: no addresses in a log
        return f"Subject: {weekly.subject(w)}\n\n{text}"
    msg = build_message(s, tag + weekly.subject(w), text, page)
    sender(s, msg)
    return f"weekly summary sent to {len(s.to)} address(es): {tag}{weekly.subject(w)}"


def run(data: Path, config: Path | None, *, now: datetime, dry_run: bool = False, test: bool = False,
        env: Mapping[str, str] | None = None, sender=send) -> str:
    """Do one digest pass; return a one-line report. `sender` is replaced in tests.
    config None = settings from the environment (GitHub Actions), weekly summary only."""
    env = os.environ if env is None else env
    s = settings_from_env(env) if config is None else load_settings(config, env)
    if test and config is None and (data / "index.json").is_file():
        # GitHub Actions test: this week's summary in the real design, marked [TEST]; it does not
        # count as the weekly send (the workflow only counts "digest send" runs).
        out = run_weekly(data, s, now=now, dry_run=dry_run, sender=sender, tag="[TEST] ")
        if not out.startswith("nothing interesting"):
            return out
    if test:                  # quiet week or local settings: the short test email
        msg = build_message(s, "ThreatLens: test email",
                            "This is a test from your ThreatLens digest settings. They work.\n", None)
        if not dry_run:
            sender(s, msg)
        return f"test email {'built' if dry_run else 'sent'} to {len(s.to)} address(es)"
    if config is None:
        return run_weekly(data, s, now=now, dry_run=dry_run, sender=sender)
    state_path = config.with_name("digest-state.json")
    state = load_state(state_path)
    period = RHYTHMS[s.rhythm]
    since = now - period
    if state["last_sent"]:
        try:
            last = _ts(state["last_sent"])
        except ValueError:
            last = since
        if s.rhythm != "alert" and now - last < period - timedelta(minutes=30):
            return f"not due: last {s.rhythm} digest was sent {state['last_sent']}"
        since = max(min(last, now), now - timedelta(days=14))
    if s.rhythm == "weekly":
        out = run_weekly(data, s, now=now, dry_run=dry_run, sender=sender)
        if not dry_run and out.startswith("weekly summary sent"):
            save_state(state_path, {"last_sent": now.isoformat().replace("+00:00", "Z"), "sent": state["sent"]})
        return out
    chosen = choose(load_cards(data), s, since=since, sent=set(state["sent"]))
    if not chosen:
        return "nothing new matches: no email"
    shown = chosen[: s.max_items]
    text, page = render(entries(shown, load_full(data, shown), s.site_url), total=len(chosen), s=s)
    msg = build_message(s, subject(chosen, len(chosen), s.rhythm), text, page)
    if dry_run:
        return msg.as_string()
    sender(s, msg)
    save_state(state_path, {"last_sent": now.isoformat().replace("+00:00", "Z"),
                            "sent": (state["sent"] + [c["id"] for c in chosen])[-KEEP_SENT:]})
    return f"sent {len(shown)} of {len(chosen)} items to {len(s.to)} address(es)"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m threatlens.digest", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=Path("site/data"), help="feed files folder (default: site/data)")
    ap.add_argument("--config", type=Path, default=Path(os.environ.get(CONFIG_ENV) or DEFAULT_CONFIG))
    ap.add_argument("--dry-run", action="store_true", help="print the email instead of sending it")
    ap.add_argument("--test", action="store_true", help="send a short test email")
    ap.add_argument("--from-env", action="store_true",
                    help="settings from THREATLENS_SMTP_* / THREATLENS_DIGEST_* variables (GitHub Actions)")
    args = ap.parse_args(argv)
    try:
        print(run(args.data, None if args.from_env else args.config, now=datetime.now(timezone.utc), dry_run=args.dry_run, test=args.test))
    except DigestError as e:
        print(f"digest: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
