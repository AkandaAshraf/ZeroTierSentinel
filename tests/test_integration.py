"""End to end: the real dashboards, started as real processes, talking to the
real collector, reached over real HTTP and rendered in a real browser.

Each dashboard runs on a spare port with its own throwaway state folder, so
nothing here touches an installed copy. No test adds a firewall rule or raises
a notification. Windows only. Skip with:  pytest -m "not integration"
"""
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(os.name != "nt", reason="the dashboards only run on Windows")]

ROOT = Path(__file__).resolve().parent.parent
NO_WINDOW = 0x08000000
KEY_HEADER = "X-ZTS-Key"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Dashboard:
    """One running dashboard process and a few ways to talk to it."""

    def __init__(self, script: str, state_path: str, data: Path, port: int | None = None):
        self.script, self.state_path, self.data = script, state_path, data
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.env = dict(os.environ, ZTSENTINEL_DATA=str(data), PYTHONUNBUFFERED="1")
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / script), "--port", str(self.port), "--interval", "5",
             *(["--no-notify"] if script == "sentinel_app.py" else [])],
            env=self.env, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, creationflags=NO_WINDOW)
        self.key = ""

    def wait_until_ready(self, timeout: float = 240.0) -> dict:
        deadline = time.time() + timeout
        key_file = self.data / "api.key"
        last = "no answer yet"
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise AssertionError(f"{self.script} exited early:\n{self.proc.stdout.read()}")
            if not self.key and key_file.exists():
                self.key = key_file.read_text(encoding="ascii").strip()
            if self.key:
                try:
                    status, _, body = self.request(self.state_path, key=True)
                    state = json.loads(body)
                    if status == 200 and state.get("ok"):
                        return state
                    last = state.get("fatal") or f"HTTP {status}"
                except (OSError, ValueError) as exc:
                    last = repr(exc)
            time.sleep(1.0)
        raise AssertionError(f"{self.script} never produced a good snapshot: {last}")

    def request(self, path, *, key=False, method="GET", body=None, headers=None, timeout=30):
        """(status, headers, body) for one request, never following redirects."""
        send = dict(headers or {})
        if key:
            send[KEY_HEADER] = self.key
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            send.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=send)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read().decode("utf-8", "replace")

    def json(self, path, **kwargs):
        status, _, body = self.request(path, key=True, **kwargs)
        return status, json.loads(body)

    def sign_in_url(self) -> str:
        """What the desktop shortcut opens: the address with a one-time ticket."""
        from ztmon import web
        return f"{self.base}/?t={web.make_ticket(self.key, self.port)}"

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@pytest.fixture(scope="module")
def sentinel(tmp_path_factory):
    dash = Dashboard("sentinel_app.py", "/api/state", tmp_path_factory.mktemp("sentinel-state"))
    try:
        dash.first_state = dash.wait_until_ready()
        yield dash
    finally:
        dash.stop()


@pytest.fixture(scope="module")
def sessions(tmp_path_factory):
    dash = Dashboard("sessions_app.py", "/api/sessions", tmp_path_factory.mktemp("sessions-state"))
    try:
        dash.first_state = dash.wait_until_ready()
        yield dash
    finally:
        dash.stop()


def is_admin() -> bool:
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


# ------------------------------------------------------------- it is alive
def test_first_real_snapshot_describes_this_machine(sentinel):
    state = sentinel.first_state
    assert state["ok"] is True and state["fatal"] is None
    assert state["host"].lower() == socket.gethostname().lower()
    assert state["elevated"] is is_admin()
    assert state["threatLevel"] in ("clear", "info", "warning", "critical") and state["headline"]
    assert {"zt", "ztConnections", "events", "firewall", "allowlist", "blocked", "advice",
            "counts", "errors", "pollCount", "pollDurationMs", "vpns"} <= set(state)
    assert state["counts"]["critical"] + state["counts"]["warning"] + state["counts"]["info"] == len(state["events"])
    assert {p["profile"] for p in state["firewall"]} == {"Domain", "Private", "Public"}
    assert "storage" not in state["errors"]


def test_it_keeps_polling(sentinel):
    _, first = sentinel.json("/api/state")
    deadline = time.time() + 90
    while time.time() < deadline:
        _, later = sentinel.json("/api/state")
        if later["pollCount"] > first["pollCount"]:
            break
        time.sleep(2)
    assert later["pollCount"] > first["pollCount"] and later["ok"] is True and not later["stale"]


def test_it_listens_on_loopback_only(sentinel):
    lan = [info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
           if not info[4][0].startswith("127.")]
    for address in lan[:2]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            assert sock.connect_ex((address, sentinel.port)) != 0, f"reachable on {address}"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        assert sock.connect_ex(("127.0.0.1", sentinel.port)) == 0


def test_state_folder_holds_the_key_and_nothing_unexpected(sentinel):
    names = {p.name for p in sentinel.data.iterdir()}
    assert "api.key" in names and names <= {"api.key", "events.jsonl", "events.jsonl.1", "allowlist.json"}
    assert re.fullmatch(r"[A-Za-z0-9_-]{32,}", sentinel.key)
    assert ROOT not in sentinel.data.parents                 # never the checkout's own state folder


# -------------------------------------------------------- access over HTTP
def test_no_key_no_answer(sentinel):
    status, headers, body = sentinel.request("/")
    assert status == 401 and "This dashboard is locked" in body
    status, headers, body = sentinel.request("/api/state")
    assert status == 401 and json.loads(body)["ok"] is False
    assert headers["Cache-Control"] == "no-store" and headers["X-Frame-Options"] == "DENY"
    for path in ("/api/events", "/api/blocks"):
        assert sentinel.request(path)[0] == 401
    for path in ("/api/allowlist", "/api/block", "/api/advice", "/api/acknowledge", "/api/test-toast"):
        assert sentinel.request(path, method="POST", body={})[0] == 401
    assert sentinel.request("/api/state", headers={KEY_HEADER: "wrong" * 9})[0] == 401
    # the key in the address opened the dashboard once; it no longer does
    for address in ("/?k=wrong", f"/?k={sentinel.key}", f"/?t={sentinel.key}", "/?t=1.2.3", "/?t="):
        status, headers, _ = sentinel.request(address)
        assert status == 401 and "Set-Cookie" not in headers, address


def test_the_shortcut_flow_swaps_a_ticket_for_a_session_cookie(sentinel):
    from ztmon import web
    ticket = web.make_ticket(sentinel.key, sentinel.port)
    status, headers, _ = sentinel.request(f"/?t={ticket}")
    assert status == 302 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"]
    assert f"zts_{sentinel.port}=" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert sentinel.key not in cookie                                     # the browser never holds the key
    session = cookie.split(";")[0]
    assert sentinel.request("/api/state", headers={"Cookie": session})[0] == 200
    # a cookie of the same name planted by another local page does not lock the dashboard
    assert sentinel.request("/api/state", headers={"Cookie": f"zts_{sentinel.port}=planted; {session}"})[0] == 200
    assert sentinel.request("/api/state", headers={"Cookie": f"zts_{sentinel.port}=planted"})[0] == 401
    assert sentinel.request("/api/state", headers={"Cookie": f"zts_{sentinel.port}={sentinel.key}"})[0] == 401

    # the ticket is spent: a second browser shown the same address stays locked
    status, headers, _ = sentinel.request(f"/?t={ticket}")
    assert status == 401 and "Set-Cookie" not in headers
    # an old one is refused, and so is one made before this dashboard took its port
    assert sentinel.request(f"/?t={web.make_ticket(sentinel.key, sentinel.port, now=time.time() - 300)}")[0] == 401

    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                          urllib.request.HTTPCookieProcessor(jar))
    with browser.open(sentinel.sign_in_url(), timeout=30) as page:
        html = page.read().decode()
        assert page.status == 200 and page.url == sentinel.base + "/"      # the ticket has left the address
    assert "<title>" in html and "sentinel.js" in html and sentinel.key not in html
    assert [c.value for c in jar] and all(c.value != sentinel.key for c in jar)
    with browser.open(f"{sentinel.base}/api/state", timeout=30) as resp:
        assert json.loads(resp.read())["ok"] is True                      # the cookie alone now works


def hello(dash, nonce="0123456789abcdef" * 2):
    return dash.request(f"/hello?n={nonce}")


def test_the_dashboard_proves_it_holds_the_key_before_being_sent_anything(sentinel):
    from ztmon import web
    nonce = "0123456789abcdef" * 2
    status, headers, body = hello(sentinel, nonce)
    assert status == 200 and body == web.hello_answer(sentinel.key, sentinel.port, nonce)
    assert sentinel.key not in body and "Set-Cookie" not in headers
    assert web.challenge(sentinel.port, sentinel.key) == web.OURS
    assert web.challenge(sentinel.port, "not-the-key-" + "x" * 31) == web.STRANGER
    # nothing else opened up with it
    assert hello(sentinel, "short")[0] == 400 and hello(sentinel, "G" * 32)[0] == 400
    assert sentinel.request(f"/hello?n={nonce}", headers={"Host": "attacker.example"})[0] == 403
    assert sentinel.request(f"/hello?n={nonce}", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert sentinel.request(f"/hello?n={nonce}", method="POST", body={})[0] == 401
    # and its answer is no ticket
    assert sentinel.request(f"/?t={int(time.time() * 1000)}.{nonce}.{body}")[0] == 401


def test_the_port_cannot_be_shared_or_taken_over_while_the_dashboard_runs(sentinel):
    for reuse in (True, False):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
            if reuse:
                second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                second.bind(("127.0.0.1", sentinel.port))
    assert sentinel.json("/api/state")[0] == 200


def test_idle_connections_cannot_freeze_the_dashboard(sentinel):
    """More silent connections than the server once allowed in all. Requests
    with the key are still answered, and the idle ones are dropped soon after."""
    held = []
    try:
        for n in range(160):
            sock = socket.create_connection(("127.0.0.1", sentinel.port), timeout=5)
            if n % 4 == 0:
                sock.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
            held.append(sock)
        started = time.time()
        for _ in range(3):
            assert sentinel.json("/api/state", timeout=15)[0] == 200
        assert time.time() - started < 15
        # the server hangs up on a connection that says nothing: about 15 s, checked every 5
        quiet = held[1]
        quiet.settimeout(40)
        assert quiet.recv(1) == b""
        assert time.time() - started < 40
    finally:
        for sock in held:
            sock.close()
    assert sentinel.json("/api/state")[0] == 200


def test_other_sites_and_rebound_names_are_refused_even_with_the_key(sentinel):
    def post(**headers):
        return sentinel.request("/api/acknowledge", key=True, method="POST", body={}, headers=headers)[0]

    assert post() == 200
    assert post(Origin=sentinel.base) == 200
    assert post(Origin="http://attacker.example") == 403
    assert post(Origin=f"{sentinel.base}.attacker.example") == 403
    assert post(Referer="http://attacker.example/page") == 403
    assert post(**{"Sec-Fetch-Site": "cross-site"}) == 403
    assert sentinel.request("/api/state", key=True, headers={"Sec-Fetch-Site": "same-site"})[0] == 403
    assert sentinel.request("/api/state", key=True, headers={"Host": f"attacker.example:{sentinel.port}"})[0] == 403
    assert sentinel.request("/api/state", key=True, headers={"Host": "127.0.0.1"})[0] == 403


def test_static_files_are_public_but_confined(sentinel):
    status, headers, body = sentinel.request("/static/sentinel.js")
    assert status == 200 and "fetch(" in body and headers["X-Content-Type-Options"] == "nosniff"
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert sentinel.request("/static/app.css")[0] == 200
    for escape in ("/static/../sentinel_app.py", "/static/..%2f..%2fsentinel_app.py",
                   "/static/..%5csentinel_app.py", "/static/%2e%2e/ztmon/core.py"):
        assert sentinel.request(escape)[0] in (401, 403, 404), escape
    # A Windows device name must be refused at once, not hang the worker
    # (the Werkzeug bug the pinned version fixes).
    started = time.time()
    for device in ("NUL:", "CON", "nul", "COM1"):
        assert sentinel.request(f"/static/{device}", timeout=15)[0] == 404, device
    assert time.time() - started < 10
    assert sentinel.request("/static/sentinel.js", headers={"Host": "attacker.example"})[0] == 403


def test_big_and_malformed_bodies_are_refused(sentinel):
    try:
        status, _, _ = sentinel.request("/api/allowlist", key=True, method="POST",
                                        body=b"x" * (16 * 1024 + 1), headers={"Content-Type": "application/json"})
    except OSError:
        status = 413      # the server may hang up on an oversized upload before it is fully sent
    assert status == 413
    assert sentinel.json("/api/state")[0] == 200                           # and it is still serving
    status, payload = sentinel.json("/api/allowlist", method="POST", body=b"{not json")
    assert status == 400 and payload["ok"] is False
    status, payload = sentinel.json("/api/allowlist", method="POST", body=b'["a", "list"]')
    assert status == 400
    assert sentinel.request("/api/state", key=True, method="DELETE")[0] == 405
    assert sentinel.request("/api/nothing-here", key=True)[0] == 404


def test_many_requests_at_once_all_succeed(sentinel):
    with ThreadPoolExecutor(max_workers=16) as pool:
        codes = list(pool.map(lambda _: sentinel.request("/api/state", key=True)[0], range(48)))
    assert codes == [200] * 48


# ------------------------------------------------------------ real actions
def test_trusted_list_is_saved_to_disk_and_survives(sentinel):
    status, payload = sentinel.json("/api/allowlist", method="POST",
                                    body={"action": "add", "bucket": "users", "value": "Integration\\Tester"})
    assert status == 200 and payload["allowlist"]["users"] == ["Integration\\Tester"]
    on_disk = json.loads((sentinel.data / "allowlist.json").read_text(encoding="utf-8"))
    assert on_disk["users"] == ["Integration\\Tester"]
    assert sentinel.json("/api/state")[1]["allowlist"]["users"] == ["Integration\\Tester"]

    status, payload = sentinel.json("/api/allowlist", method="POST",
                                    body={"action": "add", "bucket": "ips", "value": "::ffff:203.0.113.9"})
    assert payload["allowlist"]["ips"] == ["203.0.113.9"]                 # stored in canonical form
    for bucket, value in (("users", "Integration\\Tester"), ("ips", "203.0.113.9")):
        sentinel.json("/api/allowlist", method="POST", body={"action": "remove", "bucket": bucket, "value": value})
    final = json.loads((sentinel.data / "allowlist.json").read_text(encoding="utf-8"))
    assert final["ips"] == [] and final["users"] == []


# -------------------------------------------------------------- other VPNs
# Whether this machine has another VPN is not ours to assume: every check
# here holds with none, with an idle one and with a connected one.
VPN_ROW_KEYS = {"id", "product", "productId", "name", "status", "ips", "fullTunnel", "sources", "expected",
                "role", "details"}


def wait_for_next_pass(dash, passes=1, timeout=120):
    start = dash.json("/api/state")[1]["pollCount"]
    deadline = time.time() + timeout
    while time.time() < deadline:
        _, state = dash.json("/api/state")
        if state["pollCount"] >= start + passes and state["ok"] and not state["stale"]:
            return state
        time.sleep(2)
    raise AssertionError("the dashboard stopped polling")


def test_other_vpns_match_what_the_collector_sees(sentinel):
    from ztmon import core, vpn
    _, state = sentinel.json("/api/state")
    assert isinstance(state["vpns"], list)
    for row in state["vpns"]:
        assert set(row) == VPN_ROW_KEYS, sorted(row)
        assert core.VPN_ID.fullmatch(row["id"]) and row["product"] == vpn.product_name(row["productId"])
        assert row["status"] in ("connected", "idle") and row["expected"] is False
        assert isinstance(row["fullTunnel"], bool) and isinstance(row["ips"], list)
    # every VPN listed has its finding, of the right weight, and no finding lacks a row
    findings = {e["meta"]["vpn"]: e for e in state["events"] if e["kind"] in ("other-vpn", "vpn-server")}
    assert set(findings) == {row["id"] for row in state["vpns"]}
    for row in state["vpns"]:
        event = findings[row["id"]]
        if row["role"] == "server":       # an OpenVPN server: graded by whether it runs or starts by itself
            assert event["kind"] == "vpn-server" and event["severity"] in ("warning", "info")
            continue
        assert event["severity"] == ("warning" if row["status"] == "connected" else "info")
        assert row["product"] in event["title"] and event["source"] is None
    # the raw lists the rows are made from stay inside the program
    assert not {"netAdapters", "vpnConnections", "runningServices", "openvpnConfigs", "openvpnProcesses",
                "wireguardTunnels", "wgShow"} & set(state)
    # and a collector pass of our own, run through the same code, agrees
    mine = vpn.detect(core.run_collector(lookback_minutes=5, max_events=5))
    assert {(r["id"], r["product"]) for r in mine} == {(r["id"], r["product"]) for r in state["vpns"]}


def test_expected_vpns_round_trip_over_http_and_are_guarded(sentinel):
    vpn_id = "wireguard:integration-test-0a1b2c3d"

    def post(action, value, **kwargs):
        return sentinel.request("/api/allowlist", method="POST",
                                body={"action": action, "bucket": "vpns", "value": value}, **kwargs)

    # without the key, from another site, or under a rebound name: refused, and nothing is stored
    assert post("add", vpn_id)[0] == 401
    assert post("add", vpn_id, headers={KEY_HEADER: "wrong" * 9})[0] == 401
    assert post("add", vpn_id, key=True, headers={"Origin": "http://attacker.example"})[0] == 403
    assert post("add", vpn_id, key=True, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert post("add", vpn_id, key=True, headers={"Host": f"attacker.example:{sentinel.port}"})[0] == 403
    assert sentinel.json("/api/state")[1]["allowlist"]["vpns"] == []
    for junk in ("Acme Corp VPN", "<script>alert(1)</script>", "wireguard:", "WIREGUARD", vpn_id + "\n", "", 7, None):
        status, _, body = post("add", junk, key=True)
        assert status == 400 and json.loads(body)["ok"] is False, junk

    status, _, body = post("add", vpn_id, key=True)
    assert status == 200 and json.loads(body)["allowlist"]["vpns"] == [vpn_id]
    on_disk = json.loads((sentinel.data / "allowlist.json").read_text(encoding="utf-8"))
    assert on_disk["vpns"] == [vpn_id] and on_disk["ips"] == [] and on_disk["users"] == []
    assert sentinel.json("/api/state")[1]["allowlist"]["vpns"] == [vpn_id]
    status, _, body = post("remove", vpn_id, key=True)
    assert status == 200 and json.loads(body)["allowlist"]["vpns"] == []
    assert json.loads((sentinel.data / "allowlist.json").read_text(encoding="utf-8"))["vpns"] == []


def test_marking_a_real_vpn_as_expected_silences_its_finding(sentinel):
    _, state = sentinel.json("/api/state")
    if not state["vpns"]:
        pytest.skip("no other VPN on this machine to mark as expected")
    target = state["vpns"][0]["id"]
    body = {"action": "add", "bucket": "vpns", "value": target}
    try:
        assert sentinel.json("/api/allowlist", method="POST", body=body)[0] == 200
        _, now = sentinel.json("/api/state")
        assert next(v for v in now["vpns"] if v["id"] == target)["expected"] is True     # at once
        later = wait_for_next_pass(sentinel)
        assert target not in {e["meta"]["vpn"] for e in later["events"] if e["kind"] == "other-vpn"}
        assert target in {v["id"] for v in later["vpns"]}                                # still listed
    finally:
        sentinel.json("/api/allowlist", method="POST", body=dict(body, action="remove"))
    back = wait_for_next_pass(sentinel)
    assert target in {e["meta"]["vpn"] for e in back["events"] if e["kind"] == "other-vpn"}


def test_this_pcs_own_addresses_can_be_neither_trusted_nor_blocked(sentinel):
    own = [info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    for address in ["127.0.0.1", "::1", *own[:2]]:
        status, payload = sentinel.json("/api/block", method="POST", body={"action": "block", "ip": address})
        assert status == 400 and payload["ok"] is False, address
    for address in own[:1]:
        if not address.startswith("127."):
            status, payload = sentinel.json("/api/allowlist", method="POST",
                                            body={"action": "add", "bucket": "ips", "value": address})
            assert status == 400 and "own address" in payload["error"]
    for junk in ("", "not-an-ip", "10.10.10.0/24", None, 7, ["203.0.113.9"]):
        assert sentinel.json("/api/block", method="POST", body={"action": "block", "ip": junk})[0] == 400
    # the listing only ever contains rules this app created
    status, payload = sentinel.json("/api/blocks")
    assert status == 200 and all(str(r.get("rule", "")).startswith("ZTSentinel Block ") for r in payload["blocked"])


def test_findings_are_written_to_the_history_file(sentinel):
    _, state = sentinel.json("/api/state")
    _, history = sentinel.json("/api/events?limit=50")
    log = sentinel.data / "events.jsonl"
    if state["events"]:
        assert log.exists() and history["events"]
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert {r["key"] for r in rows} >= {e["key"] for e in history["events"]}
        assert {r["key"] for r in rows} >= {e["key"] for e in state["events"]}
        assert all(r["ts"] and r["kind"] and r["severity"] for r in rows)
    else:
        assert history["events"] == [] and not log.exists()
    assert sentinel.json("/api/events?limit=abc")[0] == 200


def test_acknowledge_makes_current_findings_report_again(sentinel):
    log = sentinel.data / "events.jsonl"
    before = log.read_text(encoding="utf-8").count("\n") if log.exists() else 0
    _, state = sentinel.json("/api/state")
    if not state["events"]:
        pytest.skip("this machine currently has no findings to re-report")
    assert sentinel.json("/api/acknowledge", method="POST", body={})[0] == 200
    start = state["pollCount"]
    deadline = time.time() + 90
    while time.time() < deadline and sentinel.json("/api/state")[1]["pollCount"] <= start + 1:
        time.sleep(2)
    assert log.read_text(encoding="utf-8").count("\n") > before


def test_a_second_copy_refuses_to_start(sentinel):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "sentinel_app.py"), "--port", str(sentinel.port)],
        env=sentinel.env, cwd=str(ROOT), capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW)
    assert proc.returncode == 0 and "already running" in proc.stdout
    assert sentinel.json("/api/state")[0] == 200                           # the first one is unharmed


def test_the_shortcut_and_restart_scripts_accept_the_real_dashboard(sentinel, tmp_path):
    """The scripts' own handshake, run against the dashboard itself, and the
    launcher's own ticket opened in a real browser."""
    from test_handshake_scripts import handshake
    result = handshake(sentinel.port, sentinel.key)
    assert result["launch.ps1"]["state"] == "ours" and result["restart.ps1"]["state"] == "ours"
    wrong = handshake(sentinel.port, "not-the-key-" + "x" * 31)
    assert wrong["launch.ps1"]["state"] == "stranger" and wrong["restart.ps1"]["state"] == "stranger"

    before = sentinel.json("/api/state")[1]["headline"]
    dom, log = render(f"{sentinel.base}/?t={result['launch.ps1']['ticket']}", tmp_path / "profile")
    assert "This dashboard is locked" not in dom
    # a pass may finish while the page loads, so either headline is right
    assert text_of(dom, "headline") in {before, sentinel.json("/api/state")[1]["headline"]}
    assert "Content Security Policy" not in log and "Refused to" not in log and "Uncaught" not in log
    # that ticket is now spent
    assert sentinel.request(f"/?t={result['launch.ps1']['ticket']}")[0] == 401


# ------------------------------------------- another program holds the port
def test_the_sentinel_keeps_watching_and_takes_its_port_back_from_a_stranger(tmp_path):
    """Something else is listening where the dashboard should be. The sentinel
    must not mistake it for itself and quit, and must not hand it anything:
    it says what is wrong, goes on collecting, and serves once the port is free."""
    import threading

    from stand_in import IMPOSTORS, Stranger

    from ztmon import web
    squatter = Stranger(IMPOSTORS["a login page"])
    data = tmp_path / "state"
    data.mkdir()
    dash = Dashboard("sentinel_app.py", "/api/state", data, port=squatter.port)
    lines: list[str] = []
    threading.Thread(target=lambda: lines.extend(iter(dash.proc.stdout.readline, "")), daemon=True).start()
    try:
        deadline = time.time() + 60
        while "Another program is using port" not in "".join(lines) and time.time() < deadline:
            assert dash.proc.poll() is None, f"the sentinel quit:\n{''.join(lines)}"
            time.sleep(0.5)
        said = "".join(lines)
        assert f"Another program is using port {dash.port}" in said and "already running" not in said
        assert "/?t=" not in said                              # no sign-in link for a port it does not have
        key = (data / "api.key").read_text(encoding="ascii").strip()
        # all the squatter ever received was the challenge
        seen = squatter.everything
        assert key.encode() not in seen and b"x-zts-key" not in seen.lower() and b"cookie" not in seen.lower()
        assert all(r == b"" or r.startswith(b"GET /hello?n=") for r in squatter.received)
        assert web.challenge(dash.port, key) == web.STRANGER
        # the reason is in the alert history, and the collector is running regardless
        history = [json.loads(line) for name in ("events.jsonl", "alerts.jsonl") if (data / name).exists()
                   for line in (data / name).read_text(encoding="utf-8").splitlines()]
        assert [e["meta"] for e in history if e["kind"] == "port-taken"] == [{"port": dash.port}]
    finally:
        squatter.close()
    try:
        # the squatter is gone: within a retry or two the real dashboard is there
        deadline = time.time() + 90
        while web.challenge(dash.port, key) != web.OURS:
            assert dash.proc.poll() is None and time.time() < deadline, "the port was never taken back"
            time.sleep(1)
        state = dash.wait_until_ready()
        assert state["ok"] is True and state["pollCount"] >= 1
        assert dash.request(dash.sign_in_url().replace(dash.base, ""))[0] == 302
    finally:
        dash.stop()


def test_the_sessions_dashboard_reports_a_stranger_on_its_port_and_fails(tmp_path):
    from stand_in import IMPOSTORS, Stranger
    squatter = Stranger(IMPOSTORS["a fixed answer"])
    data = tmp_path / "state"
    data.mkdir()
    try:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "sessions_app.py"), "--port", str(squatter.port)],
            env=dict(os.environ, ZTSENTINEL_DATA=str(data)), cwd=str(ROOT), capture_output=True, text=True,
            timeout=60, creationflags=NO_WINDOW)
        key = (data / "api.key").read_text(encoding="ascii").strip()
    finally:
        squatter.close()
    assert proc.returncode == 1 and f"another program is using 127.0.0.1:{squatter.port}" in proc.stderr
    assert "already running" not in proc.stdout + proc.stderr and "/?t=" not in proc.stdout
    assert key.encode() not in squatter.everything
    assert all(r == b"" or r.startswith(b"GET /hello?n=") for r in squatter.received)


# ---------------------------------------------------------------- advisor
def run_advisor(sentinel, appdata: Path, *args):
    env = dict(sentinel.env, APPDATA=str(appdata), PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, str(ROOT / "advisor.py"), *args], env=env, cwd=str(ROOT),
                          capture_output=True, text=True, encoding="utf-8", timeout=120,
                          creationflags=NO_WINDOW)


def test_advisor_end_to_end_with_a_stand_in_model(sentinel, tmp_path):
    config = tmp_path / "ZeroTierSentinel" / "advisor.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"enabled": False, "port": sentinel.port}), encoding="utf-8")
    off = run_advisor(sentinel, tmp_path, "--once")
    assert off.returncode == 0 and "The advisor is off" in off.stdout      # nothing sent until switched on

    preview = run_advisor(sentinel, tmp_path, "--preview")
    assert preview.returncode == 0, preview.stderr
    prompt = preview.stdout
    digest = json.loads(prompt[prompt.index("SUMMARY:") + len("SUMMARY:"):])
    assert digest["threat_level"] in ("clear", "info", "warning", "critical")
    # nothing that identifies this machine may be in what would be sent
    assert socket.gethostname().lower() not in prompt.lower()
    assert re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", prompt) == []
    for address in {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None)}:
        assert address.split("%")[0] not in prompt

    # a stand-in "model": a local process that answers using a label
    stub = ("import sys; p = sys.stdin.read(); "
            "print('FIRST: nothing urgent. PATTERNS: none. LIKELY BENIGN: all of it. (%d chars read)' % len(p))")
    config.write_text(json.dumps({"enabled": True, "provider": "command", "port": sentinel.port,
                                  "command": [sys.executable, "-c", stub]}), encoding="utf-8")
    once = run_advisor(sentinel, tmp_path, "--once")
    assert once.returncode == 0, once.stderr
    assert once.stdout.startswith("FIRST: nothing urgent.")
    read = int(re.search(r"\((\d+) chars read\)", once.stdout).group(1))
    assert read > len("SUMMARY:") + 100                                    # the model really got the prompt

    advice = sentinel.json("/api/state")[1]["advice"]
    assert advice["text"].startswith("FIRST: nothing urgent.") and advice["provider"].lower().startswith("python")
    assert sentinel.json("/api/advice", method="DELETE")[0] == 200
    assert sentinel.json("/api/state")[1]["advice"] is None


def test_advisor_reports_a_model_that_fails(sentinel, tmp_path):
    config = tmp_path / "ZeroTierSentinel" / "advisor.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"enabled": True, "provider": "command", "port": sentinel.port,
                                  "command": [sys.executable, "-c", "import sys; sys.exit('not signed in')"]}),
                      encoding="utf-8")
    result = run_advisor(sentinel, tmp_path, "--once")
    assert result.returncode == 1 and "not signed in" in result.stderr
    assert sentinel.json("/api/state")[1]["advice"] is None                # a failure posts nothing


def test_advice_is_stored_as_bounded_plain_text(sentinel):
    hostile = "<script>alert(1)</script>\x00\x1b[31m " + "A" * 9000
    assert sentinel.json("/api/advice", method="POST", body={"text": hostile, "provider": "x" * 200})[0] == 200
    advice = sentinel.json("/api/state")[1]["advice"]
    assert len(advice["text"]) <= 4000 and "\x00" not in advice["text"] and "\x1b" not in advice["text"]
    assert len(advice["provider"]) <= 40
    assert sentinel.json("/api/advice", method="POST", body={"text": "   "})[0] == 400
    sentinel.json("/api/advice", method="DELETE")


# ---------------------------------------------------------------- browser
def find_browser():
    pf, pf86, local = (os.environ.get(v, "") for v in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"))
    candidates = [
        rf"{pf86}\Microsoft\Edge\Application\msedge.exe", rf"{pf}\Microsoft\Edge\Application\msedge.exe",
        rf"{pf}\Google\Chrome\Application\chrome.exe", rf"{pf86}\Google\Chrome\Application\chrome.exe",
        rf"{local}\Google\Chrome\Application\chrome.exe",
        rf"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe",
        rf"{local}\BraveSoftware\Brave-Browser\Application\brave.exe",
        rf"{pf}\Chromium\Application\chrome.exe",
    ]
    return next((c for c in candidates if c and os.path.isfile(c)), None)


# Started from an administrator's prompt, the browser hands over to a copy
# without those rights and exits at once, so nothing is printed.
# --do-not-de-elevate keeps it in this process.
BROWSER_FLAGS = ["--headless=new", "--do-not-de-elevate", "--disable-gpu", "--no-first-run",
                 "--no-default-browser-check", "--disable-extensions",
                 "--disable-background-networking"]
_PASSWORD_CHECK: dict[str, dict | None] = {}


def _seed(browser: str, profile: Path) -> None:
    """Start a new profile with the browser's answer to its blank-password check.

    A Chromium browser asks Windows whether the account's password is blank the
    first time a profile is used, and Windows logs that as a failed sign-in.
    A fresh profile per test left about ten of them on this PC every run (and
    the sentinel reported them). The answer is kept in "Local State"; one seed
    run per session finds it, and every later profile starts with only that.
    """
    if browser not in _PASSWORD_CHECK:
        seed = Path(tempfile.mkdtemp(prefix="zts-browser-seed-"))
        try:
            subprocess.run([browser, *BROWSER_FLAGS, f"--user-data-dir={seed}",
                            "--virtual-time-budget=2000", "--dump-dom", "about:blank"],
                           capture_output=True, timeout=150, check=False)
            state = json.loads((seed / "Local State").read_text(encoding="utf-8"))
            found = state.get("password_manager")
            _PASSWORD_CHECK[browser] = found if isinstance(found, dict) else None
        except (OSError, ValueError, subprocess.TimeoutExpired):
            _PASSWORD_CHECK[browser] = None
        finally:
            shutil.rmtree(seed, ignore_errors=True)
    found = _PASSWORD_CHECK[browser]
    if found:
        profile.mkdir(parents=True, exist_ok=True)
        (profile / "Local State").write_text(json.dumps({"password_manager": found}),
                                             encoding="utf-8")


def render(url: str, profile: Path) -> tuple[str, str]:
    """The page's DOM after its scripts have run, and the browser's log."""
    browser = find_browser()
    if not browser:
        pytest.skip("no Chromium-family browser installed")
    _seed(browser, profile)
    proc = subprocess.run(
        [browser, *BROWSER_FLAGS, f"--user-data-dir={profile}", "--enable-logging=stderr", "--v=0",
         "--virtual-time-budget=12000", "--dump-dom", url],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=150)
    return proc.stdout, proc.stderr


def text_of(dom: str, element_id: str) -> str:
    match = re.search(rf'id="{element_id}"[^>]*>(.*?)</', dom, re.S)
    return re.sub(r"<[^>]+>", "", match.group(1)).strip() if match else ""


def test_sentinel_page_renders_live_data_in_a_real_browser(sentinel, tmp_path):
    dom, log = render(sentinel.sign_in_url(), tmp_path / "profile")
    assert "This dashboard is locked" not in dom
    headline = text_of(dom, "headline")
    assert headline and headline != "Locked", f"the page did not render: {dom[:400]}"
    assert headline == sentinel.json("/api/state")[1]["headline"]
    assert socket.gethostname().lower() in text_of(dom, "foot-host").lower()
    # the page's own scripts and styles must pass its Content-Security-Policy
    assert "Content Security Policy" not in log and "Refused to" not in log
    assert "Uncaught" not in log


def test_sentinel_page_shows_the_full_firewall_check(sentinel, tmp_path):
    wait_for_next_pass(sentinel)
    sentinel.json("/api/firewall")          # takes seconds as administrator; the page then gets the kept answer
    dom, _ = render(sentinel.sign_in_url(), tmp_path / "fw")
    assert 'class="fw-verdict"' in dom
    for question in ("owner", "service", "profiles", "listening"):
        assert f'data-fw-item="{question}"' in dom


def vpn_card(dom: str) -> str:
    match = re.search(r'<section class="card" id="vpn-card">(.*?)</section>', dom, re.S)
    assert match, "the VPN card is missing from the page"
    return match.group(1)


def test_sentinel_page_shows_the_vpn_card(sentinel, tmp_path):
    _, before = sentinel.json("/api/state")
    dom, log = render(sentinel.sign_in_url(), tmp_path / "profile")
    _, after = sentinel.json("/api/state")
    card = vpn_card(dom)
    assert "VPNs on this PC" in card
    if not before["vpns"] and not after["vpns"]:
        assert "No VPN detected" in card and "data-vpn=" not in card
    elif [v["id"] for v in before["vpns"]] == [v["id"] for v in after["vpns"]]:
        assert "No VPN detected" not in card
        assert re.findall(r'data-vpn="([^"]*)"', card) == [v["id"] for v in after["vpns"]]
        assert card.count("Not expected</button>") == len(after["vpns"])
        for row in after["vpns"]:
            assert row["product"] in card
        assert card.count(">connected</span>") == sum(v["status"] == "connected" for v in after["vpns"])
    assert "Content Security Policy" not in log and "Refused to" not in log and "Uncaught" not in log


def test_markup_planted_in_the_expected_vpn_list_never_reaches_the_page(sentinel, tmp_path):
    """The API refuses anything that is not an id, so plant the markup where
    only a program with access to the state folder could: straight into the
    trusted-list file. It must be dropped on reading, and a well-formed id
    beside it must show as plain text."""
    attack = "<img src=x onerror=\"document.title='PWNED-VPN'\">"
    status, payload = sentinel.json("/api/allowlist", method="POST",
                                    body={"action": "add", "bucket": "vpns", "value": attack})
    assert status == 400 and payload["ok"] is False
    listing = sentinel.data / "allowlist.json"
    try:
        listing.write_text(json.dumps({"ips": [], "users": [], "vpns": [
            attack, "tailscale<script>document.title='PWNED-VPN'</script>", "\"><b>PWNED-VPN</b>",
            "example-vpn:planted-by-the-test"]}), encoding="utf-8")
        _, state = sentinel.json("/api/state")
        dom, log = render(sentinel.sign_in_url(), tmp_path / "profile")
    finally:
        listing.write_text(json.dumps({"ips": [], "users": [], "vpns": []}), encoding="utf-8")

    assert state["allowlist"]["vpns"] == ["example-vpn:planted-by-the-test"]
    assert text_of(dom, "headline") not in ("", "Locked")           # the page did render
    assert "PWNED" not in dom and "onerror" not in dom
    card = vpn_card(dom)
    assert "Expected, but not seen right now" in card
    assert 'data-vpn="example-vpn:planted-by-the-test" data-vpn-action="remove"' in card
    assert "Refused to" not in log and "Content Security Policy" not in log


# A dashboard fed an invented snapshot instead of the collector, so the page
# can be shown VPNs whose names are an attack. Same app, same page, same
# access checks; only the source of the snapshot differs.
STAGED_DASHBOARD = """
import json, sys
import sentinel_app
from ztmon import web
port, snap = int(sys.argv[1]), json.load(open(sys.argv[2], encoding="utf-8"))
sentinel_app.blocker.list_blocks = list
sentinel_app.detector.notify = False
sentinel_app.poller._snapshot = snap
sentinel_app._on_snapshot(snap)
web.protect(sentinel_app.app, port)
web.serve(sentinel_app.app, port)
"""


# The same staged dashboard, except that the page it serves comes with a
# session cookie the server will not accept - what a browser window is left
# holding when the dashboard restarts underneath it.
SESSION_GONE = STAGED_DASHBOARD.replace("web.serve(", """
@sentinel_app.app.after_request
def session_gone(resp):
    from flask import request
    if request.path == "/" and resp.status_code == 200:
        resp.set_cookie(f"zts_{port}", "left-over-from-before-the-restart", httponly=True, samesite="Strict")
    return resp

web.serve(""")


def test_a_window_left_open_across_a_restart_says_it_is_signed_out(tmp_path):
    snap = {"ok": True, "ts": "2030-01-01T12:00:00+00:00", "host": "STAGED-PC", "elevated": True, "errors": {},
            "localIps": ["192.168.50.20"], "ztInterfaces": [], "tcp": [], "firewall": []}
    data = tmp_path / "state"
    data.mkdir()
    (tmp_path / "snap.json").write_text(json.dumps(snap), encoding="utf-8")
    dash = Dashboard.__new__(Dashboard)
    dash.script, dash.state_path, dash.data, dash.key = "staged", "/api/state", data, ""
    dash.port = free_port()
    dash.base = f"http://127.0.0.1:{dash.port}"
    dash.env = dict(os.environ, ZTSENTINEL_DATA=str(data), PYTHONUNBUFFERED="1")
    dash.proc = subprocess.Popen(
        [sys.executable, "-c", SESSION_GONE, str(dash.port), str(tmp_path / "snap.json")],
        env=dash.env, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        creationflags=NO_WINDOW)
    try:
        dash.wait_until_ready(timeout=60)
        dom, log = render(dash.sign_in_url(), tmp_path / "profile")
    finally:
        dash.stop()
    # the page itself loaded (the ticket was good), then its first request for data was refused
    assert "sentinel.js" in dom and "This dashboard is locked" not in dom
    assert text_of(dom, "headline") == "Locked" and 'data-locked="1"' in dom
    assert "Signed out" in dom and "desktop shortcut" in text_of(dom, "note")
    assert "no longer signed in" in " ".join(dom.split())
    assert "STAGED-PC" not in dom                              # nothing was shown as if it were current
    assert "Uncaught" not in log and "Content Security Policy" not in log


def test_hostile_vpn_names_are_shown_as_text_and_never_run(tmp_path):
    from ztmon import vpn
    img = "<img src=x onerror=\"document.title='PWNED-IMG'\">"
    script = "\"><script>document.title='PWNED-SCRIPT'</script><b>bold</b>"
    quote = "x' onmouseover='document.title=`PWNED-ATTR`' data-x='"
    snap = {
        "ok": True, "ts": "2030-01-01T12:00:00+00:00", "host": "STAGED-PC", "elevated": True, "errors": {},
        "localIps": ["192.168.50.20"], "ztInterfaces": [], "tcp": [], "firewall": [],
        "netAdapters": [
            {"name": img, "description": "WireGuard Tunnel", "status": "Up", "ifIndex": 41,
             "ips": ["10.8.0.2", "<i>10.8.0.3</i>"], "defaultRoute": True},
            {"name": script, "description": f"Example VPN adapter {script}", "status": "Up", "ifIndex": 42,
             "ips": ["10.9.0.2"], "defaultRoute": False},
        ],
        "vpnConnections": [{"name": quote, "server": script, "status": "Disconnected",
                            "tunnelType": img, "allUsers": False}],
        "runningServices": [{"name": "Tailscale", "displayName": f"Tailscale {img}"}],
    }
    data = tmp_path / "state"
    data.mkdir()
    (tmp_path / "snap.json").write_text(json.dumps(snap), encoding="utf-8")
    expected_id = vpn.instance_id("windows", vpn.clean_text(quote, 64))
    (data / "allowlist.json").write_text(json.dumps({"vpns": [expected_id]}), encoding="utf-8")

    dash = Dashboard.__new__(Dashboard)
    dash.script, dash.state_path, dash.data, dash.key = "staged", "/api/state", data, ""
    dash.port = free_port()
    dash.base = f"http://127.0.0.1:{dash.port}"
    dash.env = dict(os.environ, ZTSENTINEL_DATA=str(data), PYTHONUNBUFFERED="1")
    dash.proc = subprocess.Popen(
        [sys.executable, "-c", STAGED_DASHBOARD, str(dash.port), str(tmp_path / "snap.json")],
        env=dash.env, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        creationflags=NO_WINDOW)
    try:
        state = dash.wait_until_ready(timeout=60)
        dom, log = render(dash.sign_in_url(), tmp_path / "profile")
    finally:
        dash.stop()

    rows = state["vpns"]
    assert [(r["productId"], r["status"], r["expected"]) for r in rows] == [
        ("unknown", "connected", False), ("wireguard", "connected", False),
        ("tailscale", "idle", False), ("windows", "idle", True)]
    assert rows[1]["fullTunnel"] is True and rows[1]["ips"] == ["10.8.0.2"]
    assert len([e for e in state["events"] if e["kind"] == "other-vpn"]) == 3   # the expected one is quiet

    assert text_of(dom, "headline") not in ("", "Locked")           # the page did render
    assert "PWNED" not in re.search(r"<title>(.*?)</title>", dom, re.S).group(1)
    assert "<img src=\"x\"" not in dom and "<img src=x" not in dom  # no element was created
    assert "<b>bold</b>" not in dom and "<i>10.8.0.3</i>" not in dom and "onmouseover=\"" not in dom
    assert not re.search(r"<[^>]*\sonmouseover=", dom) and not re.search(r"<script>document", dom)
    card = vpn_card(dom)
    assert "&lt;img src=x onerror=" in card                         # there as visible text
    assert "&lt;script&gt;document.title=" in card and "PWNED-ATTR" in card
    assert re.findall(r'data-vpn="([^"]*)"', card) == [r["id"] for r in rows]
    assert card.count("Not expected</button>") == 3 and card.count(">Expected</button>") == 1
    assert card.count(">full tunnel</span>") == 1 and card.count(">connected</span>") == 2
    assert "&lt;img src=x onerror=" in re.search(r'id="alerts">(.*?)</section>', dom, re.S).group(1)
    assert "Refused to" not in log and "Content Security Policy" not in log and "Uncaught" not in log


def test_hostile_text_is_shown_as_text_and_never_runs(sentinel, tmp_path):
    """Account names and advisor replies come from outside. Store markup and
    script in both, render the page in a real browser, and check that none of
    it became part of the page or ran."""
    attack = "<img src=x onerror=\"document.title='PWNED-IMG'\">"
    script = "<script>document.title='PWNED-SCRIPT'</script><b>bold</b>"
    try:
        assert sentinel.json("/api/allowlist", method="POST",
                             body={"action": "add", "bucket": "users", "value": attack})[0] == 200
        assert sentinel.json("/api/advice", method="POST", body={"text": script, "provider": "<i>x</i>"})[0] == 200
        dom, log = render(sentinel.sign_in_url(), tmp_path / "profile")
    finally:
        sentinel.json("/api/allowlist", method="POST", body={"action": "remove", "bucket": "users", "value": attack})
        sentinel.json("/api/advice", method="DELETE")

    assert text_of(dom, "headline") not in ("", "Locked")           # the page did render
    assert "PWNED" not in re.search(r"<title>(.*?)</title>", dom, re.S).group(1)
    assert "<img src=\"x\"" not in dom and "<img src=x" not in dom  # no element was created
    assert "&lt;img src=x onerror=" in dom                          # it is there as visible text
    assert "&lt;script&gt;document.title=" in dom and "<b>bold</b>" not in dom
    assert "&lt;i&gt;x&lt;/i&gt;" in dom
    assert "Refused to" not in log and "Content Security Policy" not in log


def test_a_trusted_account_containing_a_separator_keeps_its_whole_name_on_its_button(sentinel, tmp_path):
    """The remove button used to carry "bucket|value" in one attribute and
    split it on the bar, so an account with a bar in its name could not be
    removed. Bucket and value now travel separately."""
    name = "CORP|svc|backup"
    body = {"action": "add", "bucket": "users", "value": name}
    try:
        assert sentinel.json("/api/allowlist", method="POST", body=body)[0] == 200
        dom, log = render(sentinel.sign_in_url(), tmp_path / "profile")
    finally:
        status, payload = sentinel.json("/api/allowlist", method="POST", body=dict(body, action="remove"))
    assert status == 200 and payload["allowlist"]["users"] == []       # the API always could; the page now can
    assert f'data-untrust-bucket="users" data-untrust-value="{name}"' in " ".join(dom.split())
    assert 'data-untrust="' not in dom
    assert "Uncaught" not in log and "Refused to" not in log


def test_sentinel_page_shows_it_is_locked_without_the_key(sentinel, tmp_path):
    dom, _ = render(f"{sentinel.base}/", tmp_path / "profile")
    assert "This dashboard is locked" in dom and "sentinel.js" not in dom


def test_sessions_dashboard_end_to_end(sessions, tmp_path):
    state = sessions.first_state
    assert state["ok"] is True and state["host"].lower() == socket.gethostname().lower()
    assert state["elevated"] is is_admin()
    assert os.environ["USERNAME"].lower() in str(state["currentUser"]).lower()
    assert state["counts"]["established"] == len(state["established"])
    assert state["counts"]["listening"] == len(state["listening"]) > 0
    # this very test session shows up: the dashboard's own port is listening on loopback
    mine = [r for r in state["listening"] if r["lport"] == sessions.port]
    assert not mine or (mine[0]["scope"] == "loopback" and mine[0]["exposed"] is False)
    assert sum(state["counts"]["byScope"].values()) == len(state["established"])
    assert all(r["scope"] in ("loopback", "lan", "zerotier", "internet", "any", "unknown")
               for r in state["established"] + state["listening"])
    assert state["logonSessions"], "at least the signed-in user should be listed"

    assert sessions.request("/")[0] == 401 and sessions.request("/api/sessions")[0] == 401
    assert sessions.request("/api/sessions", key=True, headers={"Host": "attacker.example"})[0] == 403
    assert sessions.request("/api/state", key=True)[0] == 404              # each app has its own API

    dom, log = render(sessions.sign_in_url(), tmp_path / "profile")
    assert "This dashboard is locked" not in dom
    assert socket.gethostname().lower() in text_of(dom, "foot-host").lower()
    assert "Content Security Policy" not in log and "Refused to" not in log


def test_the_two_dashboards_do_not_accept_each_others_keys(sentinel, sessions):
    assert sentinel.key != sessions.key                                    # separate state folders here
    assert sessions.request("/api/sessions", headers={KEY_HEADER: sentinel.key})[0] == 401
    assert sentinel.request("/api/state", headers={KEY_HEADER: sessions.key})[0] == 401
