"""Phone edition (threatlens/phone.py): build from feed files, deploy to a fake Cloudflare API.
No test talks to Cloudflare: the client runs against httpx.MockTransport."""
import base64
import json
from datetime import datetime, timezone

import httpx
import pytest

from threatlens import phone

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
TOKEN = "cf-test-token-0123456789"  # pragma: allowlist secret
ACCOUNT = "0123456789abcdef0123456789abcdef"  # pragma: allowlist secret (fake ids)
KV = "fedcba9876543210fedcba9876543210"  # pragma: allowlist secret (fake ids)


def card(i, published, month, exploited=False):
    return {"id": f"cve:CVE-2026-{i:05d}", "title": f"Flaw {i}", "published": published, "changed": published,
            "month": month, "exploited": exploited, "sev": "high", "type": "vulnerability"}


def feed(tmp_path):
    data = tmp_path / "data"
    (data / "months").mkdir(parents=True)
    cards = [card(1, "2026-11-29T10:00:00Z", "2026-11"),              # recent
             card(2, "2026-11-20T10:00:00Z", "2026-11"),              # recent
             card(3, "2026-11-01T10:00:00Z", "2026-11"),              # too old, not exploited
             card(4, "2025-03-05T10:00:00Z", "2025-03", True),        # old but exploited
             card(5, "2026-11-28T10:00:00Z", "2026-11"),              # no full item: left out
             card(6, "2026-11-28T10:00:00Z", "../etc")]               # bad month: never a path
    (data / "index.json").write_text(json.dumps({"format": 1, "generated": "2026-11-30T12:00:00Z", "items": cards}))
    full = lambda c: {**c, "summary": "s", "sources": []}             # noqa: E731
    (data / "months" / "2026-11.json").write_text(json.dumps({"format": 1, "items": [full(c) for c in cards[:3]]}))
    (data / "months" / "2025-03.json").write_text(json.dumps({"format": 1, "items": [full(cards[3])]}))
    (data / "status.json").write_text("{}")
    return data


def test_build_keeps_recent_and_exploited_and_splits_by_day(tmp_path):
    out = tmp_path / "phone"
    r = phone.build(feed(tmp_path), out, days=14, now=NOW)
    index = json.loads((out / "data" / "index.json").read_text())
    assert [c["id"][-1] for c in index["items"]] == ["1", "2", "4"]
    assert [c["month"] for c in index["items"]] == ["2026-11-29", "2026-11-20", "2025-03"]
    assert index["edition"] == {"name": "phone", "days": 14} and index["count"] == 3
    day = json.loads((out / "data" / "months" / "2026-11-29.json").read_text())
    assert day["month"] == "2026-11-29" and [i["month"] for i in day["items"]] == ["2026-11-29"]
    assert (out / "data" / "months" / "2025-03.json").is_file()
    assert sorted(p.name for p in (out / "data" / "months").iterdir()) == ["2025-03.json", "2026-11-20.json", "2026-11-29.json"]
    assert (out / "index.html").is_file() and (out / "app.js").is_file() and (out / "data" / "status.json").is_file()
    assert r["cards"] == 3 and r["day_files"] == 2 and r["month_files"] == 1 and r["missing"] == 1
    assert not list(tmp_path.glob("etc*")) and not (out / "data" / "months" / "..").resolve().name == "etc"


def test_build_refuses_a_folder_it_did_not_make_and_rebuilds_its_own(tmp_path):
    data = feed(tmp_path)
    other = tmp_path / "mine"
    other.mkdir()
    (other / "precious.txt").write_text("keep me")
    with pytest.raises(phone.PhoneError, match="refusing to empty"):
        phone.build(data, other, now=NOW)
    assert (other / "precious.txt").read_text() == "keep me"
    out = tmp_path / "phone"
    phone.build(data, out, now=NOW)
    (out / "data" / "months" / "1999-01.json").write_text("{}")       # stale file from an older build
    phone.build(data, out, now=NOW)
    assert not (out / "data" / "months" / "1999-01.json").exists()


def test_build_stops_at_cloudflares_file_size(tmp_path, monkeypatch):
    monkeypatch.setattr(phone, "MAX_FILE_BYTES", 300)
    with pytest.raises(phone.PhoneError, match="25 MiB"):
        phone.build(feed(tmp_path), tmp_path / "phone", now=NOW)


def test_build_without_feed_files(tmp_path):
    with pytest.raises(phone.PhoneError, match="cannot read"):
        phone.build(tmp_path / "nothing", tmp_path / "phone", now=NOW)


def test_hash_matches_cloudflares_example():
    # sha256(base64(content) + extension), first 32 hex characters
    import hashlib
    want = hashlib.sha256((base64.b64encode(b"hello").decode() + "json").encode()).hexdigest()[:32]
    assert phone.asset_hash(b"hello", "/data/x.json") == want and len(want) == 32


# --- deploy ---------------------------------------------------------------------------------

def built(tmp_path):
    out = tmp_path / "phone"
    phone.build(feed(tmp_path), out, now=NOW)
    return out


class FakeCloudflare:
    def __init__(self, *, already=False, fail=None):
        self.calls, self.already, self.fail = [], already, fail
        self.manifest = None

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        self.calls.append((req.method, path, req.headers.get("authorization"), req))
        ok = lambda result, status=200: httpx.Response(status, json={"success": True, "errors": [], "result": result})  # noqa: E731
        if self.fail and self.fail in path:
            return httpx.Response(403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
        if path.endswith("/assets-upload-session"):
            self.manifest = json.loads(req.content)["manifest"]
            hashes = [v["hash"] for v in self.manifest.values()]
            if self.already:
                return ok({"jwt": "completion-jwt", "buckets": []})
            return ok({"jwt": "upload-jwt", "buckets": [hashes[:2], hashes[2:]]})
        if path.endswith("/workers/assets/upload"):
            last = self.calls[-1][3]
            body = last.content.decode(errors="replace")
            final = sum(1 for c in self.calls if c[1].endswith("/assets/upload")) == 2
            assert "base64=true" in str(last.url) and body
            return ok({"jwt": "completion-jwt"} if final else {}, 201 if final else 202)
        if req.method == "PUT" and "/scripts/" in path:
            return ok({"id": "threatlens-phone"})
        if path.endswith("/subdomain"):
            return ok({"enabled": True, "previews_enabled": False})
        return httpx.Response(404, json={"success": False, "errors": []})


def run_deploy(tmp_path, fake, **kw):
    client = httpx.Client(transport=httpx.MockTransport(fake))
    return phone.deploy(built(tmp_path), account=ACCOUNT, token=TOKEN, kv_id=KV, client=client, **kw)


def test_deploy_uploads_changed_files_then_the_worker(tmp_path):
    fake = FakeCloudflare()
    r = run_deploy(tmp_path, fake)
    methods = [(m, p.rsplit("/", 1)[-1]) for m, p, *_ in fake.calls]
    assert methods == [("POST", "assets-upload-session"), ("POST", "upload"), ("POST", "upload"),
                       ("PUT", "threatlens-phone"), ("POST", "subdomain")]
    assert all(c[1].startswith(f"/client/v4/accounts/{ACCOUNT}/workers") for c in fake.calls)
    # the API token for the API calls, the upload token for the file uploads; never in a URL
    auths = [c[2] for c in fake.calls]
    assert auths == [f"Bearer {TOKEN}", "Bearer upload-jwt", "Bearer upload-jwt", f"Bearer {TOKEN}", f"Bearer {TOKEN}"]
    assert not any(TOKEN in str(c[3].url) for c in fake.calls)
    assert "/index.html" in fake.manifest and "/data/index.json" in fake.manifest
    assert not any(".threatlens-phone" in k for k in fake.manifest)
    script = fake.calls[3][3].content.decode()
    meta = json.loads(script.split('name="metadata"', 1)[1].split("\r\n\r\n", 1)[1].split("\r\n--", 1)[0])
    assert meta["assets"]["jwt"] == "completion-jwt" and meta["assets"]["config"]["run_worker_first"] is True
    assert {"type": "kv_namespace", "name": "STATE", "namespace_id": KV} in meta["bindings"]
    assert {"type": "assets", "name": "ASSETS"} in meta["bindings"] and meta["keep_bindings"] == ["secret_text"]
    assert "application/javascript+module" in script and "SITE_PASSWORD" in script      # the Worker code
    assert json.loads(fake.calls[4][3].content) == {"enabled": True, "previews_enabled": False}
    assert r["uploaded"] == r["files"]


def test_deploy_skips_upload_when_nothing_changed(tmp_path):
    fake = FakeCloudflare(already=True)
    r = run_deploy(tmp_path, fake)
    assert [p.rsplit("/", 1)[-1] for _, p, *_ in fake.calls] == ["assets-upload-session", "threatlens-phone", "subdomain"]
    assert r["uploaded"] == 0


def test_deploy_error_names_the_step_but_never_the_token(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", TOKEN)
    with pytest.raises(phone.PhoneError) as e:
        run_deploy(tmp_path, FakeCloudflare(fail="assets-upload-session"))
    assert "upload session: HTTP 403" in str(e.value) and "Authentication error" in str(e.value)
    assert TOKEN not in str(e.value)


@pytest.mark.parametrize("over, msg", [({"account": "nope"}, "account id"), ({"kv_id": "x"}, "KV namespace"),
                                       ({"name": "Bad Name"}, "Worker name"), ({"token": ""}, "not set")])
def test_deploy_checks_settings_before_any_call(tmp_path, over, msg):
    args = {"account": ACCOUNT, "token": TOKEN, "kv_id": KV, **over}
    client = httpx.Client(transport=httpx.MockTransport(lambda r: pytest.fail("no call expected")))
    with pytest.raises(phone.PhoneError, match=msg):
        phone.deploy(built(tmp_path), client=client, **args)


def test_deploy_refuses_a_folder_that_is_not_a_build(tmp_path):
    with pytest.raises(phone.PhoneError, match="not a phone build"):
        phone.manifest_of(tmp_path)


def test_main(tmp_path, monkeypatch, capsys):
    data = feed(tmp_path)
    assert phone.main(["build", "--data", str(data), "--out", str(tmp_path / "p"), "--days", "90"]) == 0
    assert "last 90 days + exploited" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        phone.main(["build", "--days", "0"])
    monkeypatch.delenv("CLOUDFLARE_API_TOKEN", raising=False)
    monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", ACCOUNT)
    monkeypatch.setenv("PHONE_KV_ID", KV)
    assert phone.main(["deploy", "--dir", str(tmp_path / "p")]) == 1
    assert "CLOUDFLARE_API_TOKEN is not set" in capsys.readouterr().err
