"""Access control on the local API.

The dashboards run elevated. These tests cover the three ways something other
than the person at the keyboard could reach a loopback port: another local
account (no key), another web page (cross-site request), and a rebound DNS
name (wrong Host).
"""
import pytest
from flask import Flask, jsonify

from ztmon import web

PORT = 5999
KEY = "k" * 43
HOST = f"127.0.0.1:{PORT}"


@pytest.fixture
def client():
    app = Flask(__name__)

    @app.route("/")
    def index():
        return "dashboard"

    @app.route("/api/state")
    def state():
        return jsonify({"ok": True})

    @app.route("/api/write", methods=["POST"])
    def write():
        return jsonify({"ok": True})

    web.protect(app, PORT, key=KEY)
    return app.test_client()


def get(client, path, **headers):
    headers.setdefault("Host", HOST)
    return client.get(path, headers=headers)


def post(client, path, **headers):
    headers.setdefault("Host", HOST)
    return client.post(path, json={}, headers=headers)


def test_no_key_is_refused(client):
    assert get(client, "/").status_code == 401
    assert get(client, "/api/state").status_code == 401
    assert post(client, "/api/write").status_code == 401


def test_wrong_key_is_refused(client):
    assert get(client, "/api/state", **{web.HEADER: "wrong"}).status_code == 401
    assert get(client, "/api/state", **{web.HEADER: KEY[:-1]}).status_code == 401
    assert get(client, "/api/state", **{web.HEADER: "k" + chr(0xE9) + "y"}).status_code == 401   # not ASCII


def test_the_key_in_the_address_no_longer_opens_anything(client):
    resp = get(client, f"/?k={KEY}")
    assert resp.status_code == 401 and "Set-Cookie" not in resp.headers
    assert get(client, f"/api/state?k={KEY}").status_code == 401
    assert get(client, f"/?t={KEY}").status_code == 401             # nor is the key a ticket
    assert get(client, "/").status_code == 401


def test_a_ticket_becomes_a_session_cookie_and_leaves_the_address(client):
    resp = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
    assert resp.status_code == 302 and resp.headers["Location"] == "/"
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert get(client, "/").status_code == 200           # cookie now carried
    assert get(client, "/api/state").status_code == 200
    assert post(client, "/api/write", Origin=f"http://{HOST}").status_code == 200


def test_key_header_works_for_scripts(client):
    assert get(client, "/api/state", **{web.HEADER: KEY}).status_code == 200
    assert post(client, "/api/write", **{web.HEADER: KEY}).status_code == 200


@pytest.mark.parametrize("host", ["attacker.example:5999", "attacker.example",
                                  "127.0.0.1:1", "127.0.0.1", "192.168.50.20:5999", ""])
def test_rebound_or_foreign_host_is_refused_even_with_the_key(client, host):
    assert get(client, "/api/state", Host=host, **{web.HEADER: KEY}).status_code == 403


@pytest.mark.parametrize("origin", [
    "http://attacker.example",
    f"http://127.0.0.1:{PORT}.attacker.example",     # prefix trick
    f"https://127.0.0.1:{PORT}",
    "http://127.0.0.1:1234",
    "null",
])
def test_cross_origin_write_is_refused_even_with_the_key(client, origin):
    resp = post(client, "/api/write", Origin=origin, **{web.HEADER: KEY})
    assert resp.status_code == 403


def test_cross_site_fetch_metadata_is_refused(client):
    resp = get(client, "/api/state", **{web.HEADER: KEY, "Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403


def test_static_files_need_no_key_but_still_need_the_right_host(client):
    assert get(client, "/static/missing.css").status_code == 404
    assert get(client, "/static/missing.css", Host="attacker.example").status_code == 403


def test_security_headers_are_set(client):
    resp = get(client, "/api/state", **{web.HEADER: KEY})
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"


def test_oversized_body_is_refused(client):
    resp = client.post("/api/write", data=b"x" * (web.MAX_BODY + 1),
                       headers={"Host": HOST, web.HEADER: KEY,
                                "Content-Type": "application/json"})
    assert resp.status_code == 413


def test_key_is_created_once_and_reused():
    first = web.load_or_create_key()
    assert len(first) >= 32
    assert web.load_or_create_key() == first


# ---------------------------------------------------------------- sentinel
# (the `sentinel` fixture lives in conftest.py)
def test_allowlist_validates_input(sentinel):
    client, h = sentinel
    bad = [{}, {"action": "add", "bucket": "ips", "value": "not-an-ip"},
           {"action": "add", "bucket": "nodes", "value": "abc"},
           {"action": "add", "bucket": "users", "value": ["x"]},
           {"action": "add", "bucket": "ips", "value": 5},
           {"action": "drop", "bucket": "ips", "value": "203.0.113.5"}]
    for body in bad:
        assert client.post("/api/allowlist", json=body, headers=h).status_code == 400, body
    assert client.post("/api/allowlist", data="[1,2]", headers=h,
                       content_type="application/json").status_code == 400


def test_allowlist_normalises_and_round_trips(sentinel, snap):
    import sentinel_app
    client, h = sentinel
    sentinel_app.poller._snapshot = snap          # a collector pass has been seen
    body = {"action": "add", "bucket": "ips", "value": "::ffff:203.0.113.5"}
    resp = client.post("/api/allowlist", json=body, headers=h)
    assert resp.get_json()["allowlist"]["ips"] == ["203.0.113.5"]
    body["action"] = "remove"
    assert client.post("/api/allowlist", json=body, headers=h).get_json()["allowlist"]["ips"] == []


def test_nothing_is_blocked_or_trusted_by_address_before_the_first_snapshot(sentinel, snap, monkeypatch):
    """Until the collector has answered once, this PC's own addresses are not
    known, so the checks that protect them would pass anything."""
    import sentinel_app
    from conftest import LAN_IP, ZT_IP
    client, h = sentinel
    called = []

    def fake_block(ip, reason="", protected=None):       # the real refusals, no firewall
        ip = sentinel_app.blocker.validate(ip, protected)
        called.append((ip, reason))
        return {"ip": ip, "rule": "r"}

    monkeypatch.setattr(sentinel_app.blocker, "block", fake_block)
    monkeypatch.setattr(sentinel_app.blocker, "unblock", lambda ip: {"ip": ip, "rule": "r"})
    assert sentinel_app._protected_ips() <= {"127.0.0.1", "::1"}             # the starting state: nothing known

    for address in (ZT_IP, LAN_IP, "203.0.113.5"):
        resp = client.post("/api/block", json={"action": "block", "ip": address}, headers=h)
        assert resp.status_code == 409 and "starting up" in resp.get_json()["error"], address
        resp = client.post("/api/allowlist", json={"action": "add", "bucket": "ips", "value": address}, headers=h)
        assert resp.status_code == 409 and resp.get_json()["ok"] is False, address
    assert called == [] and sentinel_app.load_allowlist()["ips"] == []
    # what cannot hurt still works: undoing, and trusting an account
    assert client.post("/api/block", json={"action": "unblock", "ip": "203.0.113.5"}, headers=h).status_code == 200
    assert client.post("/api/allowlist", json={"action": "remove", "bucket": "ips", "value": "203.0.113.5"},
                       headers=h).status_code == 200
    assert client.post("/api/allowlist", json={"action": "add", "bucket": "users", "value": "PC\\alice"},
                       headers=h).status_code == 200

    # a failed pass is not a snapshot either
    sentinel_app.poller._snapshot = {"ok": False, "fatal": "collector timed out after 90s", "errors": {}}
    assert client.post("/api/block", json={"action": "block", "ip": ZT_IP}, headers=h).status_code == 409

    sentinel_app.poller._snapshot = snap                                     # the first good pass
    own = client.post("/api/block", json={"action": "block", "ip": ZT_IP}, headers=h)
    assert own.status_code == 400 and "own address" in own.get_json()["error"]
    assert client.post("/api/allowlist", json={"action": "add", "bucket": "ips", "value": ZT_IP},
                       headers=h).status_code == 400
    assert client.post("/api/block", json={"action": "block", "ip": "203.0.113.5"}, headers=h).status_code == 200
    assert [a[0] for a in called] == ["203.0.113.5"]


# built with chr() so that this file itself stays plain text
UNSAFE_TEXT = [chr(0xD800), "abc" + chr(0xDFFF), chr(0xD83D) + "half a pair", chr(0) + chr(0x1F),
               chr(0x202E) + chr(0x2066), chr(0xFFFE), "x" * 5000]


@pytest.mark.parametrize("junk", UNSAFE_TEXT, ids=[ascii(t)[:16] for t in UNSAFE_TEXT])
def test_text_that_cannot_be_encoded_is_made_safe_not_a_server_error(sentinel, snap, junk):
    """A lone surrogate is valid in JSON and in a Python string, and cannot be
    written to a UTF-8 file. Every field a request can set must survive one."""
    import json

    import sentinel_app
    client, h = sentinel
    sentinel_app.poller._snapshot = snap
    raw = {"Content-Type": "application/json", **h}

    def post(path, body):
        return client.post(path, data=json.dumps(body), headers=raw)       # json.dumps escapes it: valid JSON

    for body in ({"action": "add", "bucket": "users", "value": junk},
                 {"action": "add", "bucket": "users", "value": "PC\\bob" + junk},
                 {"action": "remove", "bucket": "users", "value": junk},
                 {"action": "add", "bucket": "ips", "value": junk},
                 {"action": "add", "bucket": "vpns", "value": junk},
                 {"action": junk, "bucket": junk, "value": junk}):
        assert post("/api/allowlist", body).status_code in (200, 400), body
    for body in ({"action": "block", "ip": junk}, {"action": "unblock", "ip": junk},
                 {"action": "block", "ip": "203.0.113.5" + junk}, {"action": junk, "ip": junk}):
        assert post("/api/block", body).status_code == 400, body
    assert post("/api/advice", {"text": "FIRST: " + junk + "\nmore " + junk, "provider": junk}).status_code == 200
    state = client.get("/api/state", headers=h)
    assert state.status_code == 200
    stored = json.dumps(state.get_json(), ensure_ascii=False)
    stored.encode("utf-8")                                                   # nothing unencodable was kept
    assert chr(0) not in stored and chr(0x202E) not in stored
    assert sentinel_app.storage_error() is None
    client.delete("/api/advice", headers=h)


def test_events_limit_is_clamped_not_crashed(sentinel):
    client, h = sentinel
    for limit in ("abc", "-5", "99999999999999999999"):
        assert client.get(f"/api/events?limit={limit}", headers=h).status_code == 200


def test_block_api_rejects_bad_shapes(sentinel):
    client, h = sentinel
    for body in ({"action": "block", "ip": ["203.0.113.5"]}, {"action": "block"},
                 {"action": "nuke", "ip": "203.0.113.5"}, {"action": "block", "ip": "127.0.0.1"}):
        assert client.post("/api/block", json=body, headers=h).status_code == 400, body


def test_advice_is_stored_as_bounded_plain_text(sentinel):
    client, h = sentinel
    text = "FIRST: look at zt-peer-1\n<script>alert(1)</script>\x07" + "x" * 9000
    assert client.post("/api/advice", json={"text": text, "provider": "test"},
                       headers=h).status_code == 200
    advice = client.get("/api/state", headers=h).get_json()["advice"]
    assert len(advice["text"]) <= 4000 and "\x07" not in advice["text"]
    assert client.post("/api/advice", json={"text": 5}, headers=h).status_code == 400
    assert client.delete("/api/advice", headers=h).status_code == 200
    assert client.get("/api/state", headers=h).get_json()["advice"] is None
