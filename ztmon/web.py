"""Access control for the local dashboards.

The dashboards run elevated and can change firewall rules, so "it only listens
on 127.0.0.1" is not enough of a boundary. Four things can reach a loopback
port, or sit on it, without being the person at the keyboard:

* another account on the same PC - loopback is shared by every local user;
* a web page open in any browser, which can make the browser send requests
  to 127.0.0.1 (cross-site request forgery);
* a hostile DNS name re-pointed at 127.0.0.1 (DNS rebinding), which turns
  that page's requests into same-origin ones;
* another program listening on the dashboard's port before it starts, hoping
  to be handed whatever the shortcut sends.

So every request must (1) name this server by its loopback address, (2) not
come from another origin, and (3) carry proof of a key that only this Windows
account can read from disk. And before anything is sent to the port, whoever
listens there must prove that it holds the same key.

The key itself never goes into an address or a cookie:

* `GET /hello?n=<nonce>` answers HMAC-SHA256(key, "zts-hello|<port>|<nonce>").
  The shortcut, restart.ps1 and the advisor ask this first and stop if the
  answer is wrong. The port is part of the message, so one dashboard's answer
  is no use against the other.
* The browser is opened with a ticket, `/?t=<ms>.<nonce>.<mac>`, where mac is
  HMAC-SHA256(key, "zts-ticket|<port>|<ms>|<nonce>"). It works once, for a
  minute, on one port, and not on a server that started after it was made.
* The server swaps the ticket for an HttpOnly, SameSite=Strict cookie holding
  a random value made when the process started. It is not the key and says
  nothing about it; restarting the dashboard ends every browser session.
* Scripts send the key in the X-ZTS-Key header, after the /hello check.

What this does not stop: software already running as you can read the key
file, exactly as it can read anything else of yours.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, make_response, redirect, request

from . import core

KEY_FILE_NAME = "api.key"
HEADER = "X-ZTS-Key"
MAX_BODY = 16 * 1024

# One prefix per purpose. A MAC made for one can never be presented as the
# other, so the unauthenticated /hello cannot be used to mint a ticket.
HELLO_PREFIX = "zts-hello"
TICKET_PREFIX = "zts-ticket"
TICKET_SECONDS = 60

# What answers on a port, as far as a /hello challenge can tell.
FREE = ""                # nothing accepts connections ("" so it tests false)
OURS = "ours"            # a dashboard holding our key
STRANGER = "stranger"    # something else: it must not be sent anything

# An idle connection costs the server a slot. The limit stays under what one
# select() call can watch on Windows (512 sockets), and a connection that says
# nothing is dropped after CHANNEL_SECONDS, checked every CLEANUP_SECONDS.
CONNECTION_LIMIT = 400
CHANNEL_SECONDS = 15
CLEANUP_SECONDS = 5

_NONCE = re.compile(r"[0-9a-f]{32,64}")
_TICKET = re.compile(r"([0-9]{1,15})\.([0-9a-f]{32,64})\.([0-9a-f]{64})")

# When this process took each port. A ticket made before that was made for
# whatever held the port earlier, and is refused.
_bound_at: dict[int, float] = {}

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'")

_UNAUTHORISED_PAGE = """<!doctype html><meta charset="utf-8">
<title>ZeroTier Sentinel - locked</title>
<body style="font:14px Segoe UI,sans-serif;background:#0E161D;color:#C9D6DF;padding:48px;max-width:640px">
<h1 style="font-size:18px">This dashboard is locked</h1>
<p>Open it from the <strong>ZeroTier Sentinel</strong> desktop shortcut, or run
<code>launch.ps1</code>. That signs the browser in with a one-time ticket made
from the access key, which only your Windows account can read.</p>
<p style="color:#7B93A6">The dashboard reads sign-in history and can change
firewall rules, so it does not answer requests that are not signed in. If this
page was working a moment ago, the dashboard has been restarted: close this
window and open it from the shortcut again.</p>
</body>"""


def key_path() -> Path:
    return core.DATA / KEY_FILE_NAME


def load_or_create_key() -> str:
    """The access key, created on first use.

    It lives in the data folder. Installed, that folder is readable only by
    administrators and the account that ran setup; in a checkout it sits in
    your user profile. Either way other accounts on the PC cannot read it.
    """
    path = key_path()
    try:
        key = path.read_text(encoding="ascii").strip()
        if len(key) >= 32:
            return key
    except (OSError, UnicodeError):
        pass
    key = secrets.token_urlsafe(32)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(key, encoding="ascii")
    os.replace(tmp, path)
    return key


def is_loopback_host(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


# ------------------------------------------------------------ proof of the key
def _mac(key: str, *parts: object) -> str:
    message = "|".join(str(part) for part in parts)
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def hello_answer(key: str, port: int, nonce: str) -> str:
    """What a dashboard holding `key` on `port` answers to GET /hello?n=<nonce>."""
    return _mac(key, HELLO_PREFIX, int(port), nonce)


def make_ticket(key: str, port: int, now: float | None = None) -> str:
    """A one-time sign-in ticket for the dashboard on `port`."""
    stamp = int((time.time() if now is None else now) * 1000)
    nonce = secrets.token_hex(16)
    return f"{stamp}.{nonce}.{_mac(key, TICKET_PREFIX, int(port), stamp, nonce)}"


def ticket_url(key: str, port: int) -> str:
    """The address that signs a browser in. It works once, for a minute."""
    return f"http://127.0.0.1:{int(port)}/?t={make_ticket(key, port)}"


def challenge(port: int, key: str, timeout: float = 4.0) -> str:
    """Ask whatever listens on `port` to prove it holds `key`.

    Returns FREE, OURS or STRANGER. Nothing secret is sent: only a random
    number, which a holder of the key can sign and nobody else can.
    """
    port = int(port)
    nonce = secrets.token_hex(16)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)   # never through a proxy
    try:
        try:
            conn.connect()
        except OSError:
            return FREE
        try:
            conn.sock.settimeout(timeout)
            conn.request("GET", f"/hello?n={nonce}")
            resp = conn.getresponse()
            answer = resp.read(65)
        except (OSError, http.client.HTTPException):
            return STRANGER
    finally:
        conn.close()
    good = resp.status == 200 and hmac.compare_digest(answer, hello_answer(key, port, nonce).encode())
    return OURS if good else STRANGER


def already_serving(port: int) -> str:
    """What answers on this port: FREE (nothing), OURS or STRANGER.

    A second instance would run a second collector loop against the same
    machine, doubling the PowerShell load for no extra information - but only
    a listener that proves it holds the access key counts as an instance.
    Anything else on the port is a stranger, and must be reported, not
    mistaken for the dashboard.
    """
    return challenge(port, load_or_create_key())


# ------------------------------------------------------------------ the server
def listen_socket(port: int) -> socket.socket:
    """A socket bound to the loopback address that no other socket can share.

    A Windows socket bound the usual way for servers (SO_REUSEADDR) can be
    joined by a second socket on the same address, which then takes over the
    port when the first closes or even before. SO_EXCLUSIVEADDRUSE forbids
    that. Raises OSError if the port is taken.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        sock.bind(("127.0.0.1", int(port)))
    except OSError:
        sock.close()
        raise
    _bound_at[sock.getsockname()[1]] = time.time()
    return sock


def serve(app: Flask, port: int, sock: socket.socket | None = None) -> None:
    """Serve `app` on the loopback interface only, until the process exits.

    Pass the socket from listen_socket() to serve on a port claimed earlier.
    """
    from waitress import serve as waitress_serve
    if sock is None:
        sock = listen_socket(port)
    # waitress tries to switch address sharing on for any socket it is given;
    # on a socket bound exclusively that request is refused and changes
    # nothing (tests/test_web_server.py holds it to that).
    waitress_serve(app, sockets=[sock], threads=6, ident="ZeroTierSentinel",
                   max_request_body_size=MAX_BODY, connection_limit=CONNECTION_LIMIT,
                   channel_timeout=CHANNEL_SECONDS, cleanup_interval=CLEANUP_SECONDS,
                   _quiet=True)


def _same_origin(value: str, allowed_hosts: set[str]) -> bool:
    """Is `value` (an Origin or Referer header) one of our own origins?

    Compared as parsed scheme + host:port. A prefix test would accept
    `http://127.0.0.1:5055.attacker.example`.
    """
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme == "http" and parts.netloc.lower() in allowed_hosts


def _cookie_values(header: str | None, name: str) -> list[str]:
    """Every value the Cookie header carries under `name`.

    Cookies are shared by all ports of a host, so any local page can plant
    one with our name. A parser that keeps only the first would then hide the
    real one and lock the dashboard.
    """
    values = []
    for part in (header or "").split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == name:
            values.append(value.strip().strip('"'))
    return values


def protect(app: Flask, port: int, key: str | None = None) -> str:
    """Install host, origin and key checks plus security headers on `app`."""
    key = key or load_or_create_key()
    port = int(port)
    cookie = f"zts_{port}"
    # What a signed-in browser holds. Random, made here, gone when the process
    # ends; knowing it says nothing about the key.
    session = secrets.token_urlsafe(32)
    spent: dict[str, int] = {}          # ticket nonce -> when it stops mattering (ms)
    spent_lock = threading.Lock()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY

    def _refuse(code: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": message}), code
        return make_response(_UNAUTHORISED_PAGE, code)

    def _matches(candidate: str | None, secret: str) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8", "replace"), secret.encode())

    def _ticket_ok(ticket: str | None) -> bool:
        found = _TICKET.fullmatch(ticket or "")
        if not found:
            return False
        stamp, nonce, mac = found.groups()
        if not hmac.compare_digest(mac, _mac(key, TICKET_PREFIX, port, stamp, nonce)):
            return False
        now = int(time.time() * 1000)
        made = int(stamp)
        # a little slack backwards for a clock that was just corrected
        if not (now - TICKET_SECONDS * 1000 <= made <= now + 5000):
            return False
        if made < int(_bound_at.get(port, 0.0) * 1000):
            return False                # made for whatever held this port before us
        with spent_lock:
            for old in [n for n, until in spent.items() if until < now]:
                del spent[old]
            if nonce in spent:
                return False
            spent[nonce] = made + (TICKET_SECONDS + 10) * 1000
        return True

    def _hello():
        nonce = request.args.get("n", "")
        if not _NONCE.fullmatch(nonce):
            return make_response("n must be 32 to 64 lower-case hex characters", 400,
                                 {"Content-Type": "text/plain; charset=utf-8"})
        return make_response(hello_answer(key, port, nonce), 200,
                             {"Content-Type": "text/plain; charset=utf-8"})

    @app.before_request
    def _guard():
        # 1. Only answer to our own loopback name. A rebound DNS name arrives
        #    with its own hostname here and is refused before anything else.
        if (request.host or "").lower() not in allowed_hosts:
            return _refuse(403, "this server only answers as 127.0.0.1")

        # 2. Refuse anything a browser says came from another site. Requests
        #    from scripts carry neither header and are judged on the key alone.
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return _refuse(403, "cross-site request refused")
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("Origin") or request.headers.get("Referer")
            if origin and not _same_origin(origin, allowed_hosts):
                return _refuse(403, "cross-origin request refused")

        # Nothing this API accepts is large; refuse big bodies before reading.
        if (request.content_length or 0) > MAX_BODY:
            return _refuse(413, "request body too large")

        # The stylesheet, scripts and icons are public files from the repo.
        if request.path.startswith("/static/"):
            return None

        # The one thing answered without the key: proof that this server has
        # it, so that a caller can check before sending anything.
        if request.method == "GET" and request.path == "/hello":
            return _hello()

        # 3. Proof of the key. A browser arrives once with a ticket and leaves
        #    with a session cookie, so nothing lasting sits in its address bar
        #    or history.
        if request.method == "GET" and request.path == "/" and "t" in request.args:
            if not _ticket_ok(request.args.get("t")):
                return _refuse(401, "that sign-in link has been used or has expired")
            resp = redirect("/")
            resp.set_cookie(cookie, session, httponly=True, samesite="Strict", path="/")
            return resp
        if any(_matches(value, session) for value in _cookie_values(request.headers.get("Cookie"), cookie)):
            return None
        if _matches(request.headers.get(HEADER), key):
            return None
        return _refuse(401, "not signed in - open the dashboard from its shortcut")

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = _CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(413)
    def _too_large(_exc):
        return jsonify({"ok": False, "error": "request body too large"}), 413

    return key
