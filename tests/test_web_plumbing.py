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


def test_a_listener_that_says_nothing_is_a_stranger_and_a_closed_port_is_free():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        # it accepts the connection and never answers: not proof of anything
        assert web.challenge(port, KEY, timeout=0.3) == web.STRANGER
    assert web.challenge(port, KEY) == web.FREE               # closed again
    assert web.already_serving(port) == web.FREE and not web.already_serving(port)
    # the three answers are distinct, and only "nothing there" tests false
    assert len({web.FREE, web.OURS, web.STRANGER}) == 3 and web.OURS and web.STRANGER and not web.FREE


def test_already_serving_checks_against_the_key_on_disk(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA", tmp_path)
    asked = []
    monkeypatch.setattr(web, "challenge", lambda port, key: asked.append((port, key)) or web.OURS)
    assert web.already_serving(5055) == web.OURS
    assert asked == [(5055, web.key_path().read_text(encoding="ascii"))]


def test_server_is_bound_to_loopback_only_on_a_socket_of_its_own(monkeypatch):
    import waitress
    seen = {}
    monkeypatch.setattr(waitress, "serve", lambda app, **kwargs: seen.update(kwargs, app=app))
    app = Flask(__name__)
    sock = web.listen_socket(0)
    try:
        address, port = sock.getsockname()
        assert address == "127.0.0.1" and port in web._bound_at
        web.serve(app, port, sock)
        assert seen["sockets"] == [sock] and seen["app"] is app
        # the socket is ours, so waitress is not asked to make (and share) one
        assert "host" not in seen and "port" not in seen and "listen" not in seen
        assert seen["max_request_body_size"] == web.MAX_BODY
        # idle connections are dropped quickly and cannot use up every slot;
        # the limit stays under what select() can watch on Windows
        assert seen["channel_timeout"] <= 20 and seen["cleanup_interval"] <= 10
        assert 200 <= seen["connection_limit"] <= 500

        # without a socket it makes one for the port asked for
        made = []
        monkeypatch.setattr(web, "listen_socket", lambda p: made.append(p) or sock)
        web.serve(app, PORT)
        assert made == [PORT] and seen["sockets"] == [sock]
    finally:
        sock.close()


def test_a_port_that_is_taken_cannot_be_claimed():
    first = web.listen_socket(0)
    try:
        port = first.getsockname()[1]
        with pytest.raises(OSError):
            web.listen_socket(port)
    finally:
        first.close()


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
    resp = client.get(f"/?t={web.make_ticket(KEY, PORT)}", headers={"Host": HOST})
    cookie = resp.headers["Set-Cookie"]
    assert resp.status_code == 302 and resp.headers["Location"] == "/"
    assert cookie.startswith(f"zts_{PORT}=") and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert KEY not in cookie and KEY not in resp.headers["Location"]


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


def test_where_the_exclusive_option_does_not_exist_the_socket_is_bound_plainly(monkeypatch):
    # Only Windows has it, and only Windows lets a second socket join without it.
    monkeypatch.delattr(socket, "SO_EXCLUSIVEADDRUSE", raising=False)
    sock = web.listen_socket(0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()
