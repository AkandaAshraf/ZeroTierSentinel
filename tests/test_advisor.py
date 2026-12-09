"""The optional AI advisor: configuration, talking to the dashboard, talking
to a model, and the background loop. No test here contacts a real model."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import advisor
from ztmon import core, redact, web


# ------------------------------------------------------------------ helpers
class Stub(BaseHTTPRequestHandler):
    """A throwaway local HTTP server standing in for the dashboard or ollama."""
    reply: bytes = b"{}"
    status = 200
    seen: list = []
    challenges: list = []

    def _answer(self):
        if self.path.startswith("/hello?n="):
            # As the dashboard does: prove it holds the key before being sent it.
            # Recorded apart, with what had been asked of it by then.
            nonce = self.path.split("=", 1)[1]
            type(self).challenges.append(len(type(self).seen))
            proof = web.hello_answer(web.key_path().read_text(encoding="ascii"),
                                     self.server.server_address[1], nonce).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(proof)))
            self.end_headers()
            self.wfile.write(proof)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {name.lower(): value for name, value in self.headers.items()}
        type(self).seen.append((self.command, self.path, headers, body))
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.reply)))
        self.end_headers()
        self.wfile.write(self.reply)

    do_GET = do_POST = do_DELETE = _answer

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Stub.reply, Stub.status, Stub.seen, Stub.challenges = b"{}", 200, [], []
    httpd = HTTPServer(("127.0.0.1", 0), Stub)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def key():
    value = "advisor-test-key-" + "x" * 30
    web.key_path().write_text(value, encoding="ascii")
    yield value
    web.key_path().unlink(missing_ok=True)


def state_with(findings=1):
    return {
        "threatLevel": "warning", "counts": {"critical": 0, "warning": findings, "info": 0},
        "elevated": True, "errors": {},
        "zt": {"ok": True, "peerCount": 1, "directPeers": 1,
               "networks": [{"nwid": "1234567890abcdef", "ips": ["10.10.10.201"],
                             "cidrs": ["10.10.10.201/24"], "status": "OK", "type": "PRIVATE"}]},
        "events": [{"kind": "zt-inbound", "severity": "warning", "source": "10.10.10.55",
                    "meta": {"port": 8080, "proc": "node"}}] * findings,
        "ztConnections": [], "firewall": [], "blocked": [], "allowlist": {"ips": [], "users": []},
    }


# ------------------------------------------------------------ configuration
def test_config_defaults_to_off_and_ignores_unknown_or_broken_files(monkeypatch, tmp_path):
    path = tmp_path / "cfg" / "advisor.json"
    monkeypatch.setattr(advisor, "CONFIG_PATH", path)
    assert advisor.load_config() == advisor.DEFAULTS and advisor.DEFAULTS["enabled"] is False

    path.parent.mkdir()
    path.write_text("{not json", encoding="utf-8")
    assert advisor.load_config() == advisor.DEFAULTS
    path.write_text('["a list"]', encoding="utf-8")
    assert advisor.load_config() == advisor.DEFAULTS
    path.write_text(json.dumps({"enabled": True, "interval_minutes": 60, "surprise": "x"}), encoding="utf-8")
    cfg = advisor.load_config()
    assert cfg["enabled"] is True and cfg["interval_minutes"] == 60 and "surprise" not in cfg


@pytest.mark.parametrize("preset", sorted(advisor.PRESETS))
def test_init_writes_a_working_config_for_every_preset(monkeypatch, tmp_path, preset):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "deep" / "advisor.json")
    written = advisor.write_config(preset)
    assert written["enabled"] is True and advisor.load_config() == written
    assert written["provider"] in ("command", "ollama")
    if written["provider"] == "command":
        assert isinstance(written["command"], list) and written["command"][0] == preset
    assert advisor.provider_name(written).startswith(preset)


def test_provider_name_is_short_and_safe():
    assert advisor.provider_name({"provider": "command", "command": ["C:\\tools\\agy.exe", "-p"]}) == "agy"
    assert advisor.provider_name({"provider": "command", "command": None}) == "?"
    assert advisor.provider_name({"provider": "ollama", "model": "phi"}) == "ollama (phi)"


# ----------------------------------------------------- talking to the dashboard
def test_dashboard_calls_carry_the_key_and_never_use_a_proxy(server, key, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://203.0.113.5:9")      # must be ignored for loopback
    Stub.reply = b'{"ok": true, "n": 1}'
    assert advisor._api(server, "/api/state") == {"ok": True, "n": 1}
    assert advisor._api(server, "/api/advice", {"text": "hello"}) == {"ok": True, "n": 1}
    advisor._api(server, "/api/advice", method="DELETE")
    methods = [(m, p) for m, p, _, _ in Stub.seen]
    assert methods == [("GET", "/api/state"), ("POST", "/api/advice"), ("DELETE", "/api/advice")]
    assert all(h.get(advisor.KEY_HEADER.lower()) == key for _, _, h, _ in Stub.seen)
    # each call was preceded by its own challenge: the key is never sent on trust
    assert Stub.challenges == [0, 1, 2]
    assert json.loads(Stub.seen[1][3]) == {"text": "hello"}


def test_dashboard_problems_are_explained(server, key):
    Stub.reply = b"<html>not json</html>"
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(server, "/api/state")
    Stub.status = 401
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(server, "/api/state")
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(1, "/api/state")                               # nothing listens on port 1


def test_no_key_means_start_the_dashboard_first():
    web.key_path().unlink(missing_ok=True)
    with pytest.raises(advisor.AdvisorError, match="start the ZeroTier Sentinel dashboard"):
        advisor._api(5055, "/api/state")


# ------------------------------------------------------------------- prompt
def fake_dashboard(monkeypatch, state, history=()):
    def api(port, path, payload=None, method=None):
        if path == "/api/state":
            return state
        if path.startswith("/api/events"):
            return {"events": list(history)}
        api.posted.append((path, payload, method))
        return {"ok": True}
    api.posted = []
    monkeypatch.setattr(advisor, "_api", api)
    return api


def test_prompt_is_instructions_plus_a_digest_with_no_identifiers(monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    prompt, red, digest = advisor.build_prompt(5055)
    assert prompt.startswith(advisor.INSTRUCTIONS)
    assert "10.10.10.55" not in prompt and "1234567890abcdef" not in prompt
    assert "zt-peer-1" in prompt and digest["current_findings"][0]["source"] == "zt-peer-1"
    assert red.restore("zt-peer-1 is noisy") == "10.10.10.55 is noisy"
    assert json.loads(prompt[len(advisor.INSTRUCTIONS):])["threat_level"] == "warning"


def test_an_oversized_summary_is_trimmed_then_refused(monkeypatch):
    history = [{"kind": "zt-inbound", "severity": "warning", "source": f"10.10.10.{n % 250 + 1}",
                "ts": f"2026-01-{n % 28 + 1:02d}T{n % 24:02d}:00:00"} for n in range(600)]
    fake_dashboard(monkeypatch, state_with(findings=60), history)
    full, _, _ = advisor.build_prompt(5055)

    monkeypatch.setattr(advisor, "MAX_PROMPT_CHARS", len(full) - 1)
    trimmed, _, digest = advisor.build_prompt(5055)
    assert len(trimmed) < len(full)
    assert len(digest["alert_history"]) <= 8 and len(digest["current_findings"]) <= 25

    monkeypatch.setattr(advisor, "MAX_PROMPT_CHARS", 200)
    with pytest.raises(advisor.AdvisorError, match="too large"):
        advisor.build_prompt(5055)


def test_a_surviving_identifier_stops_the_send(monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    real = redact.build_digest

    def leaky(state, history):
        digest, red = real(state, history)
        digest["oops"] = "seen from 10.10.10.55"          # a raw address slipped through
        return digest, red

    monkeypatch.setattr(redact, "build_digest", leaky)
    with pytest.raises(advisor.AdvisorError, match="refusing to send"):
        advisor.build_prompt(5055)


# ------------------------------------------------------- command providers
class Done:
    def __init__(self, stdout="reply", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def with_tool(monkeypatch, result):
    def fake_run(args, **kwargs):
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(advisor.shutil, "which", lambda name: f"C:\\tools\\{name}.exe")
    monkeypatch.setattr(advisor.subprocess, "run", fake_run)


def test_reply_is_tidied_and_bounded(monkeypatch):
    noisy = "\x1b[1mFIRST\x1b[0m: fine\r\n\x1b]0;title\x07PATTERNS: none\x00\x08\n" + "x" * 9000
    with_tool(monkeypatch, Done(stdout=noisy))
    reply = advisor.ask({"provider": "command", "command": ["agy", "-p", "{prompt}"]}, "p")
    assert reply.startswith("FIRST: fine\nPATTERNS: none\n") and len(reply) == advisor.MAX_REPLY_CHARS
    assert "\x1b" not in reply and "\x00" not in reply and "\r" not in reply


@pytest.mark.parametrize("result,expected", [
    (Done(stdout="", stderr="not signed in\nrun agy login", returncode=1), "failed (exit 1): not signed in"),
    (Done(stdout="   \n", returncode=0), "no output"),
    (Done(stdout="partial", stderr="", returncode=3), "failed (exit 3): no output"),
])
def test_tool_failures_are_reported_with_their_reason(monkeypatch, result, expected):
    with_tool(monkeypatch, result)
    with pytest.raises(advisor.AdvisorError) as err:
        advisor.ask({"provider": "command", "command": ["agy", "-p", "{prompt}"]}, "p")
    assert expected in str(err.value)


def test_tool_that_hangs_cannot_be_started_or_is_missing(monkeypatch):
    import subprocess
    cfg = {"provider": "command", "command": ["agy", "-p", "{prompt}"], "timeout_seconds": 1}
    with_tool(monkeypatch, subprocess.TimeoutExpired("agy", 1))
    with pytest.raises(advisor.AdvisorError, match="did not answer in time"):
        advisor.ask(cfg, "p")
    with_tool(monkeypatch, PermissionError("blocked by policy"))
    with pytest.raises(advisor.AdvisorError, match="could not run agy"):
        advisor.ask(cfg, "p")
    monkeypatch.setattr(advisor.shutil, "which", lambda name: None)
    monkeypatch.setattr(advisor, "_TOOL_DIRS", {})
    with pytest.raises(advisor.AdvisorError, match="not installed or not on PATH"):
        advisor.ask(cfg, "p")


def test_a_real_child_process_gets_the_prompt_on_stdin_and_an_empty_folder():
    """End to end through a real process (this Python), not a mock."""
    import sys
    script = ("import os, sys; p = sys.stdin.read(); "
              "print('got', len(p), 'chars;', 'files here:', len(os.listdir('.')))")
    cfg = {"provider": "command", "command": [sys.executable, "-c", script]}
    assert advisor.ask(cfg, "x" * 1234) == "got 1234 chars; files here: 0"

    script = "import sys; print('arg:', sys.argv[1])"
    cfg = {"provider": "command", "command": [sys.executable, "-c", script, "{prompt}"]}
    tricky = 'a "quoted" & piped | $(thing) %PATH% ^caret'
    assert advisor.ask(cfg, tricky) == f"arg: {tricky}"


# ------------------------------------------------------------------- ollama
def test_ollama_talks_only_to_this_pc_and_returns_the_reply(server):
    Stub.reply = json.dumps({"response": "  FIRST: nothing urgent \n"}).encode()
    cfg = {"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate", "model": "phi"}
    assert advisor.ask(cfg, "the prompt") == "FIRST: nothing urgent"
    sent = json.loads(Stub.seen[0][3])
    assert sent == {"model": "phi", "prompt": "the prompt", "stream": False}


def test_ollama_problems_are_explained(server):
    cfg = {"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate"}
    Stub.reply = b'{"response": ""}'
    with pytest.raises(advisor.AdvisorError, match="empty reply"):
        advisor.ask(cfg, "p")
    Stub.reply = b"not json"
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor.ask(cfg, "p")
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor.ask({"provider": "ollama", "url": "http://127.0.0.1:1/api/generate"}, "p")


# ------------------------------------------------------------------- review
def test_review_posts_the_reply_with_real_names_restored(monkeypatch):
    api = fake_dashboard(monkeypatch, state_with())
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: look at zt-peer-1")
    cfg = dict(advisor.DEFAULTS, **advisor.PRESETS["agy"])
    reply, digest = advisor.review(cfg)
    assert reply == "FIRST: look at zt-peer-1"                 # what the model said (labels)
    assert api.posted == [("/api/advice", {"text": "FIRST: look at 10.10.10.55", "provider": "agy"}, None)]
    assert digest["threat_level"] == "warning"


def test_fingerprint_changes_only_when_the_findings_do(monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    _, _, one = advisor.build_prompt(5055)
    _, _, same = advisor.build_prompt(5055)
    fake_dashboard(monkeypatch, state_with(findings=2))
    _, _, more = advisor.build_prompt(5055)
    assert advisor._fingerprint(one) == advisor._fingerprint(same) != advisor._fingerprint(more)
    one["alert_history"] = [{"anything": 1}]                   # history alone does not trigger a review
    assert advisor._fingerprint(one) == advisor._fingerprint(same)


# ------------------------------------------------------------- command line
@pytest.fixture
def cli(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")

    def run(*args):
        monkeypatch.setattr("sys.argv", ["advisor.py", *args])
        code = advisor.main()
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


def test_cli_init_preview_and_off_switch(cli, monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    code, out, _ = cli()
    assert code == 0 and "The advisor is off" in out            # nothing is sent until configured

    code, out, _ = cli("--preview")                             # preview works even while off
    assert code == 0 and out.startswith(advisor.INSTRUCTIONS) and "10.10.10.55" not in out

    code, out, _ = cli("--init", "ollama")
    assert code == 0 and "Wrote" in out and advisor.load_config()["enabled"] is True


def test_cli_once_prints_the_reply_and_reports_errors(cli, monkeypatch):
    api = fake_dashboard(monkeypatch, state_with())
    cli("--init", "agy")
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: all quiet")
    code, out, _ = cli("--once")
    assert code == 0 and out.strip() == "FIRST: all quiet" and len(api.posted) == 1

    def broken(cfg, prompt):
        raise advisor.AdvisorError("agy did not answer in time")
    monkeypatch.setattr(advisor, "ask", broken)
    code, out, err = cli("--once")
    assert code == 1 and "advisor: agy did not answer in time" in err


def test_background_loop_asks_only_when_the_picture_changes_and_survives_errors(cli, monkeypatch):
    cli("--init", "agy")
    states = [state_with(1), state_with(1), state_with(2), "boom", "crash", state_with(2)]
    asked, naps = [], []

    def api(port, path, payload=None, method=None):
        if path == "/api/state":
            current = states[min(len(naps), len(states) - 1)]
            if current == "boom":
                raise advisor.AdvisorError("the dashboard on port 5055 did not answer")
            if current == "crash":
                raise RuntimeError("unexpected")
            return current
        return {"events": []} if path.startswith("/api/events") else {"ok": True}

    def nap(seconds):
        naps.append(seconds)
        if len(naps) >= len(states):
            raise KeyboardInterrupt

    monkeypatch.setattr(advisor, "_api", api)
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: asked.append(1) or "ok")
    monkeypatch.setattr(advisor.time, "sleep", nap)
    with pytest.raises(KeyboardInterrupt):
        cli()
    assert len(asked) == 2                                      # first look, then once more when it changed
    assert naps[0] == 30 * 60                                   # default interval, never under 5 minutes


def test_background_loop_interval_has_a_floor(cli, monkeypatch, tmp_path):
    cli("--init", "agy")
    cfg = advisor.load_config()
    cfg["interval_minutes"] = 0
    advisor.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
    fake_dashboard(monkeypatch, state_with())
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "ok")
    naps = []

    def nap(seconds):
        naps.append(seconds)
        raise KeyboardInterrupt

    monkeypatch.setattr(advisor.time, "sleep", nap)
    with pytest.raises(KeyboardInterrupt):
        cli()
    assert naps == [30 * 60]            # 0 means "use the default", not "ask constantly"


def test_state_folder_is_the_throwaway_one():
    assert str(core.DATA) in str(web.key_path())
