"""The pieces around the access checks: the single-instance probe, the server
binding, origin comparison and the key file."""
import socket

import pytest
from flask import Flask, jsonify

from ztmon import core, web

PORT = 5997
HOST = f"127.0.0.1:{PORT}"
KEY = "p" * 43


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


def test_already_serving_detects_a_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        assert web.already_serving(port) is True
    assert web.already_serving(port) is False               # closed again


def test_server_is_bound_to_loopback_only(monkeypatch):
    import waitress
    seen = {}
    monkeypatch.setattr(waitress, "serve", lambda app, **kwargs: seen.update(kwargs, app=app))
    app = Flask(__name__)
    web.serve(app, PORT)
    assert seen["host"] == "127.0.0.1" and seen["port"] == PORT and seen["app"] is app
    assert seen["max_request_body_size"] == web.MAX_BODY


def test_loopback_names():
    assert all(web.is_loopback_host(h) for h in ("127.0.0.1", "localhost", "::1"))
    assert not any(web.is_loopback_host(h)
                   for h in ("0.0.0.0", "192.168.50.20", "localhost.attacker.example", ""))


@pytest.mark.parametrize("value,same", [
    (f"http://{HOST}", True), (f"http://{HOST}/page?x=1", True), (f"http://LOCALHOST:{PORT}", True),
    (f"https://{HOST}", False), (f"http://{HOST}.attacker.example", False),
    (f"http://127.0.0.1:{PORT + 1}", False), ("null", False), ("", False), ("http://[bad", False),
])
def test_origin_comparison_is_exact(value, same):
    assert web._same_origin(value, {HOST, f"localhost:{PORT}"}) is same


def test_referer_is_checked_when_origin_is_absent(client):
    def post(**headers):
        return client.post("/api/write", json={}, headers=dict({"Host": HOST, web.HEADER: KEY}, **headers))
    assert post(Referer=f"http://{HOST}/").status_code == 200
    assert post(Referer="http://attacker.example/x").status_code == 403
    assert post().status_code == 200                         # a script sends neither header


def test_locked_page_is_html_and_api_refusal_is_json(client):
    page = client.get("/", headers={"Host": HOST})
    assert page.status_code == 401 and b"This dashboard is locked" in page.data
    api = client.get("/api/state", headers={"Host": HOST})
    assert api.status_code == 401 and api.get_json()["ok"] is False
    assert page.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]


def test_cookie_is_scoped_to_its_port_and_not_readable_by_scripts(client):
    resp = client.get(f"/?k={KEY}", headers={"Host": HOST})
    cookie = resp.headers["Set-Cookie"]
    assert resp.status_code == 302 and resp.headers["Location"] == "/"
    assert cookie.startswith(f"zts_{PORT}=") and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert KEY not in resp.headers["Location"]


def test_head_requests_are_guarded_like_get(client):
    assert client.head("/api/state", headers={"Host": HOST}).status_code == 401
    assert client.head("/api/state", headers={"Host": HOST, web.HEADER: KEY}).status_code == 200


def test_a_short_or_unreadable_key_file_is_replaced(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA", tmp_path)
    web.key_path().write_text("too-short", encoding="ascii")
    key = web.load_or_create_key()
    assert len(key) >= 32 and web.key_path().read_text(encoding="ascii") == key
    web.key_path().write_bytes(b"\xff\xfe not ascii " + b"x" * 40)
    assert web.load_or_create_key() != key
    assert not web.key_path().with_name("api.key.tmp").exists()


def test_protect_creates_a_key_when_none_is_given(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA", tmp_path)
    app = Flask(__name__)
    key = web.protect(app, 5998)
    assert key == web.key_path().read_text(encoding="ascii")
    assert app.test_client().get("/", headers={"Host": "127.0.0.1:5998"}).status_code == 401
    assert app.config["MAX_CONTENT_LENGTH"] == web.MAX_BODY


def test_oversized_upload_is_answered_as_json(client):
    resp = client.post("/api/write", data=b"x" * (web.MAX_BODY + 10),
                       headers={"Host": HOST, web.HEADER: KEY, "Content-Type": "application/octet-stream"})
    assert resp.status_code == 413 and resp.get_json()["ok"] is False
