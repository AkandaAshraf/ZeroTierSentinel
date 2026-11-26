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
import socket
import subprocess
import sys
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

    def __init__(self, script: str, state_path: str, data: Path):
        self.script, self.state_path, self.data = script, state_path, data
        self.port = free_port()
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
            "counts", "errors", "pollCount", "pollDurationMs"} <= set(state)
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
    assert sentinel.request("/?k=wrong")[0] == 401


def test_the_shortcut_flow_swaps_the_key_for_a_cookie(sentinel):
    status, headers, _ = sentinel.request(f"/?k={sentinel.key}")
    assert status == 302 and headers["Location"] == "/"
    cookie = headers["Set-Cookie"]
    assert f"zts_{sentinel.port}=" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie

    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                          urllib.request.HTTPCookieProcessor(jar))
    with browser.open(f"{sentinel.base}/?k={sentinel.key}", timeout=30) as page:
        html = page.read().decode()
        assert page.status == 200 and page.url == sentinel.base + "/"      # the key has left the address
    assert "<title>" in html and "sentinel.js" in html and sentinel.key not in html
    with browser.open(f"{sentinel.base}/api/state", timeout=30) as resp:
        assert json.loads(resp.read())["ok"] is True                      # the cookie alone now works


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


def render(url: str, profile: Path) -> tuple[str, str]:
    """The page's DOM after its scripts have run, and the browser's log."""
    browser = find_browser()
    if not browser:
        pytest.skip("no Chromium-family browser installed")
    proc = subprocess.run(
        # Started from an administrator's prompt, the browser hands over to a
        # copy without those rights and exits at once, so nothing is printed.
        # --do-not-de-elevate keeps it in this process.
        [browser, "--headless=new", "--do-not-de-elevate", "--disable-gpu", "--no-first-run",
         "--no-default-browser-check", "--disable-extensions", "--disable-background-networking",
         f"--user-data-dir={profile}", "--enable-logging=stderr", "--v=0",
         "--virtual-time-budget=12000", "--dump-dom", url],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=150)
    return proc.stdout, proc.stderr


def text_of(dom: str, element_id: str) -> str:
    match = re.search(rf'id="{element_id}"[^>]*>(.*?)</', dom, re.S)
    return re.sub(r"<[^>]+>", "", match.group(1)).strip() if match else ""


def test_sentinel_page_renders_live_data_in_a_real_browser(sentinel, tmp_path):
    dom, log = render(f"{sentinel.base}/?k={sentinel.key}", tmp_path / "profile")
    assert "This dashboard is locked" not in dom
    headline = text_of(dom, "headline")
    assert headline and headline != "Locked", f"the page did not render: {dom[:400]}"
    assert headline == sentinel.json("/api/state")[1]["headline"]
    assert socket.gethostname().lower() in text_of(dom, "foot-host").lower()
    # the page's own scripts and styles must pass its Content-Security-Policy
    assert "Content Security Policy" not in log and "Refused to" not in log
    assert "Uncaught" not in log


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
        dom, log = render(f"{sentinel.base}/?k={sentinel.key}", tmp_path / "profile")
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

    dom, log = render(f"{sessions.base}/?k={sessions.key}", tmp_path / "profile")
    assert "This dashboard is locked" not in dom
    assert socket.gethostname().lower() in text_of(dom, "foot-host").lower()
    assert "Content Security Policy" not in log and "Refused to" not in log


def test_the_two_dashboards_do_not_accept_each_others_keys(sentinel, sessions):
    assert sentinel.key != sessions.key                                    # separate state folders here
    assert sessions.request("/api/sessions", headers={KEY_HEADER: sentinel.key})[0] == 401
    assert sentinel.request("/api/state", headers={KEY_HEADER: sessions.key})[0] == 401
