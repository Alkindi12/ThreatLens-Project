"""Security hardening (issue #37): size limits, zip/gzip bombs, secret redaction end to end."""
import gzip
import io
import json
import logging
import zipfile
from pathlib import Path
from datetime import datetime, timezone

import httpx
import pytest

from threatlens import db, http
from threatlens.collectors.base import Collector
from threatlens.collectors.cve_program import CveProgramCollector, _read_member
from threatlens.collectors.epss import EpssCollector
from threatlens.publish import export, write_status
from threatlens.redact import MASK, RedactingFilter, redact, redact_deep

T0 = datetime(2026, 11, 17, 12, tzinfo=timezone.utc)


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


# -- size limits -----------------------------------------------------------------

def test_get_refuses_an_announced_oversize_body():
    c = client(lambda r: httpx.Response(200, content=b"x" * 2000))
    with pytest.raises(http.TooLarge, match="announces"):
        http.get("https://example.org/a", client=c, max_bytes=1000)


def test_get_refuses_an_oversize_stream_without_a_length():
    def endless(_):
        return httpx.Response(200, stream=httpx.ByteStream(b"y" * 5000), headers={"Transfer-Encoding": "chunked"})
    c = client(endless)
    with pytest.raises(http.TooLarge):
        http.get("https://example.org/b", client=c, max_bytes=1000)


def test_get_within_the_limit_keeps_body_and_headers():
    c = client(lambda r: httpx.Response(200, json={"ok": True}, headers={"ETag": '"1"'}))
    resp = http.get("https://example.org/c", client=c, max_bytes=1000)
    assert resp.json() == {"ok": True} and resp.headers["ETag"] == '"1"'


def test_download_stops_and_removes_the_partial_file(tmp_path):
    c = client(lambda r: httpx.Response(200, stream=httpx.ByteStream(b"z" * 10_000)))
    dest = tmp_path / "big.zip"
    with pytest.raises(http.TooLarge):
        http.download("https://example.org/d", dest, client=c, max_bytes=1000)
    assert not dest.exists()


def test_gunzip_refuses_a_gzip_bomb():
    bomb = gzip.compress(b"0" * 1_000_000)          # 1 MB of zeros packs to ~1 KB
    assert len(bomb) < 5_000
    with pytest.raises(http.TooLarge):
        http.gunzip(bomb, max_bytes=100_000)
    assert http.gunzip(gzip.compress(b"fine"), max_bytes=100) == b"fine"


def zip_with(name: str, data: bytes) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    buf.seek(0)
    return zipfile.ZipFile(buf)


def test_zip_bomb_member_is_refused():
    z = zip_with("cves/CVE-2026-0001.json", b"\0" * 20_000_000)   # ~1000x compression
    with pytest.raises(http.TooLarge, match="zip bomb"):
        _read_member(z, z.infolist()[0], 50_000_000)


def test_oversize_zip_member_is_refused():
    z = zip_with("cves/CVE-2026-0002.json", json.dumps({"x": "a" * 5000}).encode())
    with pytest.raises(http.TooLarge, match="limit"):
        _read_member(z, z.infolist()[0], 1000)


def test_cve_program_fails_on_a_bomb_instead_of_filling_memory(tmp_path):
    path = tmp_path / "delta.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("deltaCves/CVE-2026-0003.json", b"\0" * 20_000_000)
    with pytest.raises(http.TooLarge):
        list(CveProgramCollector._records_in_zip(path))


def test_epss_gzip_bomb_fails_the_run_and_writes_nothing(conn, monkeypatch):
    monkeypatch.setattr("threatlens.http.MAX_GUNZIP_BYTES", 10_000)
    monkeypatch.setattr("threatlens.http.gunzip.__defaults__", (10_000,))
    bomb = gzip.compress(b"#model_version:v1,score_date:2026-11-16T00:00:00Z\ncve,epss,percentile\n" + b"0" * 1_000_000)
    epss = EpssCollector(http=client(lambda r: httpx.Response(200, content=bomb)))
    report = epss.run(conn, now=T0)
    assert report.status == "failed" and "TooLarge" in report.error


# -- secret redaction ------------------------------------------------------------

SECRET = "S3cr3tValue-9f8e7d"  # pragma: allowlist secret


@pytest.mark.parametrize("text, leaked", [
    (f"connection to postgresql://owner:{SECRET}@ep-x.neon.tech/db failed", SECRET),
    (f"GET https://api.example/v1?apiKey={SECRET}&page=2", SECRET),
    (f"headers: Authorization: Bearer {SECRET}", SECRET),
    ("token ghp_abcdefghijklmnopqrstuvwxyz0123 rejected", "ghp_abcdefghijklmnopqrstuvwxyz0123"),  # pragma: allowlist secret
    (f"password={SECRET}", SECRET),
])
def test_redact_shapes(text, leaked):
    out = redact(text)
    assert leaked not in out and MASK in out


def test_redact_known_values_and_deep(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    monkeypatch.setenv("DATABASE_URL", "postgresql://owner:Pa55word-xyz@host/db")  # pragma: allowlist secret
    assert redact(f"bad key {SECRET} and Pa55word-xyz") == f"bad key {MASK} and {MASK}"
    assert redact_deep({"a": [f"x {SECRET}"], "n": 3}) == {"a": [f"x {MASK}"], "n": 3}
    assert redact("plain text stays") == "plain text stays" and redact(None) is None


def test_logging_filter(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    record = logging.LogRecord("t", logging.ERROR, __file__, 1, "nvd failed with key %s", (SECRET,), None)
    RedactingFilter().filter(record)
    assert SECRET not in record.getMessage()


class Leaky(Collector):
    name = "leaky"

    def fetch(self, since):
        raise RuntimeError(f"upstream said: invalid apiKey {SECRET} for postgresql://u:{SECRET}@h/db")

    def convert(self, raw):  # pragma: no cover
        return None


def test_secrets_never_reach_the_database_or_status_json(conn, tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", SECRET)
    report = Leaky().run(conn, now=T0)
    assert report.status == "failed" and SECRET not in report.error
    run_id = db.start_run(conn)
    db.finish_run(conn, run_id, result="failed", sources_run=["leaky"], added=0, updated=0,
                  notes={"sources": {"leaky": {"error": f"raw {SECRET}"}}})
    with conn.cursor() as cur:
        cur.execute("SELECT last_error FROM source_state WHERE source='leaky'")
        assert SECRET not in cur.fetchone()["last_error"]
        cur.execute("SELECT notes::text AS n FROM runs WHERE id=%s", (run_id,))
        assert SECRET not in cur.fetchone()["n"]
    site = tmp_path / "data"
    write_status(conn, site, export(conn, site, now=T0), now=T0)
    status = (site / "status.json").read_text()
    assert SECRET not in status and MASK in status


def test_redact_every_login_address_and_the_backup_passphrase(monkeypatch):
    """Step 20 (#16): the backup passphrase and the passwords of the reader, retention and owner
    logins are scrubbed too, not only DATABASE_URL's."""
    monkeypatch.setenv("THREATLENS_BACKUP_PASSPHRASE", "backup-pass-phrase-0123456789")  # pragma: allowlist secret
    monkeypatch.setenv("READER_DATABASE_URL", "postgresql://threatlens_reader:Rd-s3cret-1@h/db")  # pragma: allowlist secret
    monkeypatch.setenv("RETENTION_DATABASE_URL", "postgresql://threatlens_retention:Rt%2Fs3cret@h/db")  # pragma: allowlist secret
    monkeypatch.setenv("OWNER_DATABASE_URL", "not a url ::: [")       # unparsable: ignored, no crash
    text = "gpg said backup-pass-phrase-0123456789; login Rd-s3cret-1 and Rt/s3cret and Rt%2Fs3cret"
    out = redact(text)
    for leaked in ("backup-pass-phrase-0123456789", "Rd-s3cret-1", "Rt/s3cret", "Rt%2Fs3cret"):
        assert leaked not in out, leaked


def test_redact_survives_a_malformed_database_url(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@[bad-ipv6/db")
    assert redact("nothing secret here") == "nothing secret here"


def test_no_owner_specific_repository_in_code():
    """Self-hosting (Stage 5): a fork must not call, link or identify as the original copy.

    The repository comes from $GITHUB_REPOSITORY / the Worker's GITHUB_REPO / the git remote.
    LICENSE (copyright line) and docs/ placeholders are not code and are left out.
    """
    import subprocess
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run(["git", "grep", "-n", "-i", "alkindi12", "--", "threatlens", "ops", "scripts", ".github", "tests",
                          ":!tests/test_security.py"], cwd=root, capture_output=True, text=True)
    assert out.stdout == "", out.stdout
