"""threatlens.doctor: the self-hosting setup check (Stage 5). No network: pure checks only."""
import pytest

from threatlens import backup, doctor
from threatlens.doctor import FAIL, OK, WARN

SECRET = "postgresql://u:VerySecretPass123@ep-x.c-8.eu-central-1.aws.neon.tech/db?sslmode=require"  # pragma: allowlist secret


def levels(checks):
    return {c.name: c.level for c in checks}


def test_python_version():
    assert doctor.check_python((3, 12, 0)).level == OK
    assert doctor.check_python((3, 11, 9)).level == FAIL


def test_missing_tools_are_warnings_not_failures():
    assert all(c.level == WARN for c in doctor.check_tools(lambda _: None))
    assert all(c.level == OK for c in doctor.check_tools(lambda t: f"/usr/bin/{t}"))


@pytest.mark.parametrize("value, level", [
    (None, FAIL), ("", FAIL),
    ("CREATE ROLE x", FAIL), ("mysql://h/db", FAIL),
    ("postgresql://kali@127.0.0.1:5433/threatlens", OK),
    ("postgresql://u@localhost/db", OK),
    ("postgresql://u:p@ep-x.neon.tech/db", WARN),                       # remote without TLS
    (SECRET, OK),
])
def test_database_address_shape(value, level):
    assert doctor.check_dsn("DATABASE_URL", value, required=True).level == level


def test_local_database_is_only_a_warning_for_an_actions_copy():
    assert levels(doctor.check_settings({}, local_run=False))["DATABASE_URL"] == WARN
    assert levels(doctor.check_settings({}))["DATABASE_URL"] == FAIL


def test_actions_layout_checks_all_three_logins():
    got = levels(doctor.check_settings({"COLLECTOR_DATABASE_URL": SECRET}))
    assert got["COLLECTOR_DATABASE_URL"] == OK
    assert got["READER_DATABASE_URL"] == FAIL and got["RETENTION_DATABASE_URL"] == FAIL
    assert "DATABASE_URL" not in got


def test_passphrase_and_contact():
    short = levels(doctor.check_settings({"THREATLENS_BACKUP_PASSPHRASE": "x" * 5}))
    assert short["THREATLENS_BACKUP_PASSPHRASE"] == FAIL
    assert doctor.MIN_PASSPHRASE == backup.MIN_PASSPHRASE
    assert levels(doctor.check_settings({"THREATLENS_CONTACT_URL": "http://x"}))["THREATLENS_CONTACT_URL"] == FAIL
    assert levels(doctor.check_settings({"GITHUB_REPOSITORY": "someone/threatlens"}))["GITHUB_REPOSITORY"] == OK


def test_no_value_is_ever_printed():
    env = {"COLLECTOR_DATABASE_URL": SECRET, "READER_DATABASE_URL": SECRET, "RETENTION_DATABASE_URL": "bad",
           "NVD_API_KEY": "nvd-key-123456", "GEMINI_API_KEY": "AIza-gemini-key-987",  # pragma: allowlist secret
           "THREATLENS_BACKUP_PASSPHRASE": "correct horse battery staple!"}  # pragma: allowlist secret
    _, text = doctor.report(doctor.check_settings(env))
    for v in env.values():
        if len(v) > 3:
            assert v not in text
    assert "VerySecretPass123" not in text and "neon.tech" not in text


def test_workflow_uses_finds_if_lines_and_skips_comments(tmp_path):
    (tmp_path / "a.yml").write_text(
        "# needs secrets.IN_A_COMMENT\n"
        "jobs:\n  x:\n    if: vars.SWITCH == 'on'\n"
        "    env:\n      A: ${{ secrets.NEEDED }}\n      T: ${{ secrets.GITHUB_TOKEN }}\n")
    assert doctor.workflow_uses(tmp_path) == {"secrets": {"NEEDED"}, "vars": {"SWITCH"}}


def test_real_workflows_need_the_three_logins_and_list_only_known_optionals():
    uses = doctor.workflow_uses()
    assert set(doctor.LOGINS) <= uses["secrets"]
    assert {"EXPLAIN_ENABLED", "THREATLENS_BACKUP"} <= uses["vars"]
    optional_used = (uses["secrets"] | uses["vars"]) & set(doctor.OPTIONAL)
    assert optional_used == set(doctor.OPTIONAL), "an OPTIONAL entry no workflow reads any more"


def test_compare_repo():
    uses = {"secrets": {"COLLECTOR_DATABASE_URL", "GEMINI_API_KEY", "THREATLENS_BACKUP_PASSPHRASE"},
            "vars": {"EXPLAIN_ENABLED", "THREATLENS_BACKUP"}}
    got = levels(doctor.compare_repo(uses, set(), {"EXPLAIN_ENABLED": "true", "THREATLENS_BACKUP": "on"}))
    assert got["secret COLLECTOR_DATABASE_URL"] == FAIL      # required
    assert got["secret GEMINI_API_KEY"] == WARN             # optional on its own ...
    assert got["AI summaries"] == FAIL and got["backups"] == FAIL   # ... but its switch is on
    ok = levels(doctor.compare_repo(uses, uses["secrets"], {"EXPLAIN_ENABLED": "true", "THREATLENS_BACKUP": "on"}))
    assert set(ok.values()) == {OK}


def test_phone_site_switch_needs_its_settings():
    uses = doctor.workflow_uses()
    assert {"PHONE_SITE", "CLOUDFLARE_ACCOUNT_ID", "PHONE_KV_ID"} <= uses["vars"]
    assert "CLOUDFLARE_API_TOKEN" in uses["secrets"]
    off = levels(doctor.compare_repo(uses, set(), {}))
    assert off["secret CLOUDFLARE_API_TOKEN"] == WARN and "phone site" not in off      # off: optional
    on = levels(doctor.compare_repo(uses, set(), {"PHONE_SITE": "on", "PHONE_KV_ID": "x"}))
    assert on["phone site"] == FAIL
    ready = doctor.compare_repo(uses, {"CLOUDFLARE_API_TOKEN"},
                                {"PHONE_SITE": "on", "CLOUDFLARE_ACCOUNT_ID": "a", "PHONE_KV_ID": "k"})
    assert not [c for c in ready if c.name == "phone site"]


def test_report_exit_code():
    assert doctor.report([doctor.Check(WARN, "a", "b")])[0] == 0
    assert doctor.report([doctor.Check(FAIL, "a", "b")])[0] == 1


def test_main_rejects_odd_repo():
    with pytest.raises(SystemExit):
        doctor.main(["--github", "--repo", "evil.com#/x"])
