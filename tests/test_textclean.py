"""Reader-facing text clean-up (1.1): id-only titles, Linux kernel boilerplate, GitHub Markdown."""
import pytest

from threatlens.textclean import KERNEL_LEAD, clean_item, clean_markdown, display_title, is_id_only

KERNEL = (f"{KERNEL_LEAD} ntfs: fail the mount when $MFT needs its own extent records "
          "Mounting a crafted image hangs the mount process forever.")
GHSA = ("Reported from https://github.com/lxc/incus/security/advisories/GHSA-48q5-w887-33wv "
        "### Summary Instance snapshots ignore the `restricted.containers.lowlevel=block` setting; "
        "see [the docs](https://example.org/x) for **more**. ### Details The hook `raw.lxc` runs. "
        "### Proof of concept Run `incus snapshot` with a crafted hook. ### Credits Someone")


def test_id_only_title_takes_the_first_sentence_of_the_description():
    title, _ = clean_item("CVE-2026-8863", "The NFC handshake uses a fixed challenge. An attacker can replay it.",
                          ["CVE-2026-8863"])
    assert title == "The NFC handshake uses a fixed challenge"


def test_id_only_title_stays_when_there_is_no_description():
    assert clean_item("CVE-2026-8863", "", ["CVE-2026-8863"]) == ("CVE-2026-8863", "")


def test_long_derived_title_is_cut_at_a_word():
    title = display_title("cve-2026-1", "word " * 80, ["CVE-2026-1"])
    assert len(title) <= 142 and title.endswith(" …") and "  " not in title


def test_is_id_only():
    assert is_id_only(" cve-2026-1 ", ["CVE-2026-1"])
    assert not is_id_only("CVE-2026-1 in Foo", ["CVE-2026-1"])
    assert not is_id_only("", ["CVE-2026-1"])


def test_linux_kernel_title_and_summary():
    title, summary = clean_item("ntfs: fail the mount when $MFT needs its own extent records", KERNEL, ["CVE-1"])
    assert title == "Linux kernel: ntfs: fail the mount when $MFT needs its own extent records"
    assert summary == "Mounting a crafted image hangs the mount process forever."


def test_github_markdown_becomes_plain_text_and_stops_before_the_poc():
    _, summary = clean_item("Incus: snapshots ignore a setting", GHSA, ["GHSA-48Q5-W887-33WV"])
    assert summary == ("Instance snapshots ignore the restricted.containers.lowlevel=block setting; "
                       "see the docs for more. Details The hook raw.lxc runs.")


@pytest.mark.parametrize("text", [
    "Use C# 12 or later; see issue #123 and `#` in the URL.",
    "__sys_sendmsg+0x16d/0x1e3 a > b",
    "Plain description with no Markdown at all.",
])
def test_text_that_only_looks_like_markdown_is_kept(text):
    out = clean_markdown(text)
    assert "#123" in out or "#" not in text
    assert "__sys_sendmsg" in out or "__sys" not in text


@pytest.mark.parametrize("title, summary, ids", [
    ("CVE-2026-1", "First. Second.", ["CVE-2026-1"]),
    ("ext4: fix deadlock", f"{KERNEL_LEAD} ext4: fix deadlock We observe ** WARNING ** in `#` cases", ["CVE-2"]),
    ("Incus", GHSA, ["GHSA-1"]),
    ("x", "> ### Root Cause > > text ### Impact more", ["GHSA-2"]),
])
def test_cleaning_twice_changes_nothing(title, summary, ids):
    once = clean_item(title, summary, ids)
    assert clean_item(*once, ids) == once


@pytest.mark.parametrize("title, vendors, products, expected", [
    ("Privilege escalation in the Session Restore component", ["Mozilla"], ["Firefox"],
     "Firefox: Privilege escalation in the Session Restore component"),
    ("Desktop Window Manager Elevation of Privilege Vulnerability", ["Microsoft"],
     ["Windows 10 Version 1809", "Windows 11 24H2", "Windows Server 2022"],
     "Microsoft: Desktop Window Manager Elevation of Privilege Vulnerability"),
    ("Firefox crash in WebRender", ["Mozilla"], ["Firefox"], "Firefox crash in WebRender"),
    ("Aureus ERP through 1.6.0 Stored XSS", ["aureuserp"], ["aureuserp"], "Aureus ERP through 1.6.0 Stored XSS"),
    ("Denial of Service in ws", [], ["ws"], "Denial of Service in ws"),
    ("Sssd: sssd: denial of service", ["Red Hat"], ["Red Hat Enterprise Linux 10"], "Sssd: denial of service"),
    ("Token signing key allows admin access", [], [], "Token signing key allows admin access"),
    ("Token signing key allows admin access", ["n/a"], ["x" * 60], "Token signing key allows admin access"),
])
def test_product_in_front_of_titles_that_do_not_name_it(title, vendors, products, expected):
    title2, _ = clean_item(title, "", ["CVE-2026-1"], vendors, products)
    assert title2 == expected
    assert clean_item(title2, "", ["CVE-2026-1"], vendors, products)[0] == title2


@pytest.mark.parametrize("raw, expected", [
    ("Booking Calendar for Appointments &amp; Services", "Booking Calendar for Appointments & Services"),
    ("double &amp;amp; escaped", "double & escaped"),
    ("tag &lt;script&gt; shown as text", "tag <script> shown as text"),
    ("R&D and AT&T stay", "R&D and AT&T stay"),
])
def test_html_character_codes_are_decoded(raw, expected):
    title, summary = clean_item(raw, raw, ["CVE-2026-1"])
    assert title == expected and summary == expected
    assert clean_item(title, summary, ["CVE-2026-1"]) == (title, summary)
