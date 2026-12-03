"""The browser assistant (threatlens/web/assist.js) uses the same explanation prompt and
limits as the server (threatlens/explain), so a reader's own model follows the same rules."""
import re

from threatlens import explain
from threatlens.site import CSP, WEB_DIR


def js_prompt() -> str:
    js = (WEB_DIR / "assist.js").read_text(encoding="utf-8")
    block = js.split("// PROMPT-START", 1)[1].split("// PROMPT-END", 1)[0]
    return re.search(r"const SYSTEM = `(.*?)`;", block, re.S).group(1)


def test_browser_prompt_is_the_server_prompt_with_arabic_off():
    assert js_prompt() == explain.SYSTEM_INSTRUCTION.replace("{arabic}", "")


def test_browser_limits_match_the_server():
    js = (WEB_DIR / "assist.js").read_text(encoding="utf-8")
    assert f"MAX_PART = {explain.MAX_PART_CHARS}" in js and f"MIN_PART = {explain.MIN_PART_CHARS}" in js
    assert f"MAX_SUMMARY = {explain.MAX_SUMMARY_CHARS}" in js
    assert explain.KEV_ACTION.replace("'", "\\'") in js or explain.KEV_ACTION in js.replace('" +\n                     "', "")


def test_page_may_connect_only_to_itself_and_the_readers_model():
    expected = ("connect-src 'self' https://generativelanguage.googleapis.com https://api.groq.com "
                "http://127.0.0.1:11434 http://localhost:11434;")
    assert expected in CSP
    assert expected in (WEB_DIR / "index.html").read_text(encoding="utf-8")
    js = (WEB_DIR / "assist.js").read_text(encoding="utf-8")
    assert 'credentials: "omit"' in js and 'referrerPolicy: "no-referrer"' in js
