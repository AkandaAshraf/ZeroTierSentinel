"""The real server on a real socket, and what happens when the program on
the port is not the dashboard at all.

A stand-in listener plays the other program. It records every byte it is
sent, so the tests can show that the key never reaches it.
"""
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest
from flask import Flask, jsonify
from stand_in import IMPOSTORS, KEY, Stranger, assert_nothing_secret_reached, http, nonce_of

import advisor
from ztmon import web


@pytest.fixture
def stranger():
    made = []

    def start(respond):
        made.append(Stranger(respond))
        return made[-1]
    yield start
    for one in made:
        one.close()


@pytest.fixture
def key_on_disk():
    web.key_path().write_text(KEY, encoding="ascii")
    yield KEY
    web.key_path().unlink(missing_ok=True)


@pytest.mark.parametrize("name", sorted(IMPOSTORS))
def test_a_program_that_cannot_prove_it_holds_the_key_is_a_stranger(stranger, key_on_disk, name):
    listener = stranger(IMPOSTORS[name])
    assert web.challenge(listener.port, KEY, timeout=0.5) == web.STRANGER
    if name != "silence":
        assert web.already_serving(listener.port) == web.STRANGER
    listener.wait_for(1)
    assert_nothing_secret_reached(listener)


def test_the_stand_in_would_pass_if_it_had_the_key(stranger):
    """The check on the check: the same stand-in, given the key, is accepted."""
    listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, nonce_of(req))))
    assert web.challenge(listener.port, KEY) == web.OURS
    assert web.challenge(listener.port, "another-key-" + "x" * 31) == web.STRANGER


@pytest.mark.parametrize("name", ["a fixed answer", "a login page", "a refusal", "the right key for another port"])
def test_the_advisor_sends_a_stranger_nothing(stranger, key_on_disk, name):
    listener = stranger(IMPOSTORS[name])
    with pytest.raises(advisor.AdvisorError, match="was not sent"):
        advisor._api(listener.port, "/api/state")
    with pytest.raises(advisor.AdvisorError, match="something other than ZeroTier Sentinel"):
        advisor._api(listener.port, "/api/advice", {"text": "PRIVATE-NOTE-FOR-THE-DASHBOARD"})
    with pytest.raises(advisor.AdvisorError):
        advisor._api(listener.port, "/api/advice", method="DELETE")
    listener.wait_for(3)
    assert len(listener.received) == 3
    assert_nothing_secret_reached(listener, b"PRIVATE-NOTE", b"/api/")


def test_the_advisor_says_so_when_nothing_is_listening(key_on_disk):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(advisor.AdvisorError, match="nothing is listening"):
        advisor._api(port, "/api/state")


# --------------------------------------------------------- the real server
class Live:
    def __init__(self):
        app = Flask("live")

        @app.route("/")
        def index():
            return "dashboard"

        @app.route("/api/state")
        def state():
            return jsonify({"ok": True})

        @app.route("/api/echo", methods=["POST"])
        def echo():
            return jsonify({"ok": True})

        self.sock = web.listen_socket(0)
        self.port = self.sock.getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        web.protect(app, self.port, key=KEY)
        threading.Thread(target=web.serve, args=(app, self.port, self.sock), daemon=True).start()
        deadline = time.time() + 20
        while web.challenge(self.port, KEY) != web.OURS:
            assert time.time() < deadline, "the server never came up"
            time.sleep(0.1)

    def request(self, path, headers=None, timeout=10):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read().decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@pytest.fixture(scope="module")
def live():
    return Live()       # a daemon thread: it ends with the test run


def test_the_real_server_answers_the_challenge_and_only_for_its_own_port_and_key(live):
    assert web.challenge(live.port, KEY) == web.OURS
    assert web.challenge(live.port, "k" * 43) == web.STRANGER
    status, _, body = live.request(f"/hello?n={'ab' * 16}")
    assert status == 200 and body == web.hello_answer(KEY, live.port, "ab" * 16)
    assert body != web.hello_answer(KEY, live.port + 1, "ab" * 16)
    assert live.request("/hello?n=short")[0] == 400
    assert live.request("/")[0] == 401 and live.request("/api/state")[0] == 401


def test_a_ticket_signs_in_over_real_http_once(live):
    status, headers, _ = live.request(f"/?t={web.make_ticket(KEY, live.port)}")
    assert status == 302 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"].split(";")[0]
    assert KEY not in headers["Set-Cookie"]
    assert live.request("/api/state", headers={"Cookie": cookie})[0] == 200
    assert live.request("/api/state", headers={"Cookie": f"zts_{live.port}=planted; {cookie}"})[0] == 200
    assert live.request("/api/state", headers={web.HEADER: KEY})[0] == 200
    assert live.request(f"/?k={KEY}")[0] == 401


def test_a_ticket_made_before_the_server_took_the_port_is_refused_over_real_http(live):
    assert web._bound_at[live.port] <= time.time()
    stale = web.make_ticket(KEY, live.port, now=web._bound_at[live.port] - 0.5)
    assert live.request(f"/?t={stale}")[0] == 401


def test_nothing_else_can_bind_the_port_while_it_is_served(live):
    """The usual server setting lets a second socket join the same address
    and take the port over. Ours must not."""
    for reuse in (True, False):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
            if reuse:
                second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                second.bind(("127.0.0.1", live.port))
    with pytest.raises(OSError):
        web.listen_socket(live.port)
    assert web.challenge(live.port, KEY) == web.OURS              # and it is still ours


@pytest.mark.skipif(os.name != "nt", reason="SO_EXCLUSIVEADDRUSE is a Windows option")
def test_the_listening_socket_stays_exclusive_after_the_server_has_it(live):
    # waitress asks for address sharing on every socket it is handed; on an
    # exclusively bound one that request must have changed nothing
    assert live.sock.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
    assert live.sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0


@pytest.mark.skipif(os.name != "nt", reason="shows the Windows behaviour the exclusive socket prevents")
def test_the_usual_server_socket_really_can_be_joined():
    """Why the test above matters: without the exclusive option the second
    bind succeeds. If Windows ever changes this, the comment in web.py is stale."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as first, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
        first.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        first.bind(("127.0.0.1", 0))
        first.listen(1)
        second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        second.bind(("127.0.0.1", first.getsockname()[1]))


def test_idle_connections_do_not_stop_a_signed_in_request(live):
    """More silent connections than the server used to allow in total, some
    having sent half a request. A request with the key is still answered."""
    held = []
    try:
        for n in range(150):
            sock = socket.create_connection(("127.0.0.1", live.port), timeout=5)
            if n % 3 == 0:
                sock.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
            held.append(sock)
        assert len(held) + 50 < web.CONNECTION_LIMIT
        started = time.time()
        for _ in range(3):
            status, _, body = live.request("/api/state", headers={web.HEADER: KEY}, timeout=10)
            assert status == 200 and json.loads(body) == {"ok": True}
        assert web.challenge(live.port, KEY) == web.OURS
        assert time.time() - started < 10
    finally:
        for sock in held:
            sock.close()
