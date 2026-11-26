"""Access control for the local dashboards.

The dashboards run elevated and can change firewall rules, so "it only listens
on 127.0.0.1" is not enough of a boundary. Three things can reach a loopback
port without being the person at the keyboard:

* another account on the same PC - loopback is shared by every local user;
* a web page open in any browser, which can make the browser send requests
  to 127.0.0.1 (cross-site request forgery);
* a hostile DNS name re-pointed at 127.0.0.1 (DNS rebinding), which turns
  that page's requests into same-origin ones.

So every request must (1) name this server by its loopback address, (2) not
come from another origin, and (3) carry a key that only this Windows account
can read from disk. The desktop shortcut reads the key and hands it over once;
after that the browser holds it as an HttpOnly, SameSite=Strict cookie.

What this does not stop: software already running as you can read the key
file, exactly as it can read anything else of yours.
"""
from __future__ import annotations

import hmac
import os
import secrets
import socket
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, jsonify, make_response, redirect, request

from . import core

KEY_FILE_NAME = "api.key"
HEADER = "X-ZTS-Key"
MAX_BODY = 16 * 1024

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'")

_UNAUTHORISED_PAGE = """<!doctype html><meta charset="utf-8">
<title>ZeroTier Sentinel - locked</title>
<body style="font:14px Segoe UI,sans-serif;background:#0E161D;color:#C9D6DF;padding:48px;max-width:640px">
<h1 style="font-size:18px">This dashboard is locked</h1>
<p>Open it from the <strong>ZeroTier Sentinel</strong> desktop shortcut, or run
<code>launch.ps1</code>. That hands the browser the access key, which only your
Windows account can read.</p>
<p style="color:#7B93A6">The dashboard reads sign-in history and can change
firewall rules, so it does not answer requests that do not carry the key.</p>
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


def already_serving(port: int) -> bool:
    """True if something already answers on this port.

    A second instance would run a second collector loop against the same
    machine, doubling the PowerShell load for no extra information.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def serve(app: Flask, port: int) -> None:
    """Serve `app` on the loopback interface only, until the process exits."""
    from waitress import serve as waitress_serve
    waitress_serve(app, host="127.0.0.1", port=port, threads=6, ident="ZeroTierSentinel",
                   max_request_body_size=MAX_BODY, _quiet=True)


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


def protect(app: Flask, port: int, key: str | None = None) -> str:
    """Install host, origin and key checks plus security headers on `app`."""
    key = key or load_or_create_key()
    cookie = f"zts_{port}"
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY

    def _refuse(code: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": message}), code
        return make_response(_UNAUTHORISED_PAGE, code)

    def _key_ok(candidate: str | None) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode(), key.encode())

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

        # 3. The key. Accepted once in the URL to bootstrap the browser, then
        #    swapped for a cookie so it does not linger in the address bar.
        if request.method == "GET" and request.path == "/" and "k" in request.args:
            if not _key_ok(request.args.get("k")):
                return _refuse(401, "wrong access key")
            resp = redirect("/")
            resp.set_cookie(cookie, key, httponly=True, samesite="Strict", path="/")
            return resp
        if _key_ok(request.cookies.get(cookie)) or _key_ok(request.headers.get(HEADER)):
            return None
        return _refuse(401, "access key required - open the dashboard from its shortcut")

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
