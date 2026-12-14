"""The optional AI advisor: configuration, talking to the dashboard, talking
to a model, and the background loop. No test here contacts a real model."""
import copy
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
    code, out, _ = cli("--once")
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


def test_while_off_it_keeps_running_so_the_page_can_turn_it_on(cli, monkeypatch):
    rounds = []

    def tick(self, now):
        rounds.append(self.cfg.get("enabled"))
        raise KeyboardInterrupt
    monkeypatch.setattr(advisor.Loop, "tick", tick)
    with pytest.raises(KeyboardInterrupt):
        cli()
    assert rounds == [False]


# --------------------------------------------------- the check-in loop
class Dash:
    """The dashboard as the loop sees it: check-ins, answers, the picture."""

    def __init__(self, monkeypatch, state=None, questions=(), wanted=None, down=False):
        self.state, self.questions, self.wanted, self.down = state or state_with(), list(questions), wanted, down
        self.polls, self.answers, self.advice = [], [], []
        monkeypatch.setattr(advisor, "_api", self)

    def __call__(self, port, path, payload=None, method=None):
        if self.down:
            raise advisor.AdvisorError("the dashboard on port 5055 did not answer")
        if path == "/api/advisor/poll":
            self.polls.append(payload)
            return {"ok": True, "wanted": self.wanted,
                    "questions": [q for q in self.questions if q not in [a["id"] for a in self.answers]]}
        if path == "/api/advisor/answer":
            self.answers.append(payload)
            if payload["state"] in ("answered", "failed"):
                self.questions = [q for q in self.questions if q["id"] != payload["id"]]
            return {"ok": True}
        if path == "/api/state":
            return self.state
        if path.startswith("/api/events"):
            return {"events": []}
        if path == "/api/advice":
            self.advice.append(payload)
            return {"ok": True}
        raise AssertionError(path)


def keyed(state):
    state["events"] = [dict(e, key=f"zt:10.10.10.55:{n}") for n, e in enumerate(state["events"])]
    return state


def enabled(preset="claude", **extra):
    return {**advisor.DEFAULTS, **copy.deepcopy(advisor.PRESETS[preset]), "enabled": True, **extra}


def test_a_round_reports_status_and_looks_at_the_picture_once_per_interval(monkeypatch):
    dash = Dash(monkeypatch)
    asked = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: asked.append(prompt) or "FIRST: quiet")
    monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/" + name)
    loop = advisor.Loop(enabled())
    assert loop.tick(1000.0) == advisor.POLL_SECONDS
    assert dash.polls[0] == {"enabled": True, "preset": "claude", "provider": "claude", "error": None}
    assert len(asked) == 1 and dash.advice[0]["text"] == "FIRST: quiet"
    loop.tick(1005.0)
    assert len(asked) == 1                                      # not again until the interval is up
    loop.tick(1000.0 + 30 * 60)
    assert len(asked) == 1                                      # the picture has not changed
    dash.state = state_with(findings=2)
    loop.tick(1000.0 + 60 * 60)
    assert len(asked) == 2                                      # it has


def test_the_interval_has_a_floor_and_a_default():
    assert advisor.Loop(enabled(interval_minutes=0)).interval == 30 * 60
    assert advisor.Loop(enabled(interval_minutes=1)).interval == 5 * 60
    assert advisor.Loop(enabled(interval_minutes="x")).interval == 30 * 60


def test_a_question_about_one_finding_gets_that_finding_and_context(monkeypatch):
    state = keyed(state_with(findings=2))
    state["events"][1] = dict(state["events"][1], kind="failed-logon",
                              meta={"origin": "browser", "count": 3, "process": ["msedge.exe"]})
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][1]["key"]}])
    prompts = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: prompts.append(prompt) or "zt-peer-1 is fine")
    advisor.Loop(enabled()).tick(1.0)
    assert [a["state"] for a in dash.answers] == ["working", "answered"]
    assert dash.answers[1]["text"] == "10.10.10.55 is fine" and dash.answers[1]["provider"] == "claude"
    prompt = prompts[0]
    assert prompt.startswith(advisor.QUESTION) and "10.10.10.55" not in prompt
    data = json.loads(prompt[len(advisor.QUESTION):])
    assert data["finding"]["kind"] == "failed-logon" and data["finding"]["browsers"] == ["msedge.exe"]
    assert data["about_this_kind"] == advisor.KIND_NOTES["failed-logon"]
    assert len(data["context"]["current_findings"]) == 2
    assert "zt:" not in prompt                                   # the key names an address; never sent


def test_a_question_about_everything_posts_the_review(monkeypatch):
    dash = Dash(monkeypatch, questions=[{"id": "q1", "key": "summary"}])
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: zt-peer-1")
    advisor.Loop(enabled("codex")).tick(1.0)
    assert dash.advice == [{"text": "FIRST: 10.10.10.55", "provider": "codex"}]
    assert dash.answers[-1] == {"id": "q1", "state": "answered", "text": "FIRST: 10.10.10.55",
                                "provider": "codex"}


def test_a_question_fails_politely(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "gone", "key": "no-such-finding"},
                                               {"id": "q2", "key": state["events"][0]["key"]}])
    loop = advisor.Loop(enabled())

    def broken(cfg, prompt):
        raise advisor.AdvisorError("'claude' is not installed or not on PATH")
    monkeypatch.setattr(advisor, "ask", broken)
    loop.tick(1.0)
    assert dash.answers[-1] == {"id": "gone", "state": "failed",
                                "error": "that finding is no longer on the dashboard"}
    loop.tick(2.0)
    assert dash.answers[-1]["error"] == "'claude' is not installed or not on PATH"
    loop.tick(3.0)
    assert dash.polls[-1]["error"] == "'claude' is not installed or not on PATH"   # shown on the page

    off = advisor.Loop(dict(advisor.DEFAULTS))
    dash.questions = [{"id": "q3", "key": "summary"}]
    off.tick(4.0)
    assert dash.answers[-1] == {"id": "q3", "state": "failed", "error": "choose an AI on the dashboard first"}


def test_the_page_can_switch_to_a_built_in_setup_by_name_only(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    dash = Dash(monkeypatch, wanted="codex")
    loop = advisor.Loop(enabled("agy", interval_minutes=45, port=5055))
    assert loop.tick(1.0) == 0.0
    saved = advisor.load_config()
    assert saved["command"] == advisor.PRESETS["codex"]["command"] and saved["interval_minutes"] == 45
    assert loop.cfg == saved
    dash.wanted = None
    loop.tick(2.0)
    assert dash.polls[-1]["preset"] == "codex"
    # anything that is not one of ours is ignored, and so is a command
    for odd in ("calc", "../agy", {"command": ["calc"]}, ["claude"]):
        dash.wanted = odd
        loop.tick(3.0)
        assert advisor.load_config()["command"] == advisor.PRESETS["codex"]["command"]
    advisor.PRESETS["codex"]["command"].append("mutated")       # the saved config is a copy
    try:
        assert advisor.load_config()["command"][-1] == "-"
    finally:
        advisor.PRESETS["codex"]["command"].pop()


def test_status_names_the_setup_and_a_missing_tool(monkeypatch):
    monkeypatch.setattr(advisor, "_find_tool", lambda name: None)
    assert advisor.preset_of(dict(advisor.DEFAULTS)) is None
    assert advisor.preset_of(enabled("gemini")) == "gemini"
    assert advisor.preset_of(enabled("claude", command=["claude", "-p"])) == "custom"
    assert advisor.ready_problem(enabled("codex")) == "'codex' is not installed or not on PATH"
    assert advisor.ready_problem(enabled("ollama")) is None
    assert advisor.ready_problem(dict(advisor.DEFAULTS)) is None


def test_an_unreachable_dashboard_is_retried_slowly_and_errors_do_not_kill_the_loop(monkeypatch):
    Dash(monkeypatch, down=True)
    assert advisor.Loop(enabled()).tick(1.0) == advisor.RETRY_SECONDS
    naps = []

    def tick(self, now):
        if len(naps) == 0:
            raise RuntimeError("unexpected")
        raise KeyboardInterrupt

    monkeypatch.setattr(advisor.Loop, "tick", tick)
    monkeypatch.setattr(advisor.time, "sleep", naps.append)
    with pytest.raises(KeyboardInterrupt):
        advisor.run(enabled())
    assert naps == [advisor.POLL_SECONDS]


def test_codex_reads_its_prompt_from_standard_input_in_a_read_only_sandbox():
    argv = advisor.PRESETS["codex"]["command"]
    assert argv[:2] == ["codex", "exec"] and argv[-1] == "-"
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert not any("{prompt}" in a for a in argv)                # never on the command line


def test_state_folder_is_the_throwaway_one():
    assert str(core.DATA) in str(web.key_path())


def test_an_unexpected_failure_still_closes_the_question(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][0]["key"]}])

    def broken(cfg, prompt):
        raise ValueError("invalid literal for int()")
    monkeypatch.setattr(advisor, "ask", broken)
    loop = advisor.Loop(enabled())
    assert loop.tick(1.0) == advisor.POLL_SECONDS                # the loop goes on
    assert [a["state"] for a in dash.answers] == ["working", "failed"]
    assert "unexpected error" in dash.answers[-1]["error"]


def test_while_the_ai_thinks_the_advisor_keeps_checking_in(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][0]["key"]}])
    monkeypatch.setattr(advisor, "HEARTBEAT_SECONDS", 0.05)

    def slow(cfg, prompt):
        advisor.time.sleep(0.4)
        return "ok"
    monkeypatch.setattr(advisor, "ask", slow)
    advisor.Loop(enabled()).tick(1.0)
    busy = [p for p in dash.polls if p.get("busy")]
    assert len(busy) >= 2 and busy[0]["preset"] == "claude"
    assert dash.answers[-1]["state"] == "answered"


def test_answers_in_any_script_are_sent_as_utf8(server, key):
    text = "答" * 4000
    advisor._api(server, "/api/advice", {"text": text})
    _, _, _, body = Stub.seen[-1]
    assert len(body) < 16 * 1024 and json.loads(body.decode("utf-8"))["text"] == text


def test_a_hand_made_setup_is_kept_beside_a_chosen_one(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    mine = enabled("ollama", model="my-own-model")
    advisor.CONFIG_PATH.write_text(json.dumps(mine), encoding="utf-8")
    Dash(monkeypatch, wanted="claude")
    advisor.Loop(advisor.load_config()).tick(1.0)
    assert advisor.load_config()["command"] == advisor.PRESETS["claude"]["command"]
    backup = json.loads((tmp_path / "advisor.json.bak").read_text(encoding="utf-8"))
    assert backup["model"] == "my-own-model"
