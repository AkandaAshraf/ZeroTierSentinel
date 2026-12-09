"""launch.ps1 and restart.ps1 check what is on the port before sending it
anything. Their own functions are lifted out and run against a stand-in
listener that records every byte it receives. Windows only; no browser, no
scheduled task and no administrator rights are involved.
"""
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

import pytest
from flask import Flask
from stand_in import IMPOSTORS, KEY, Stranger, assert_nothing_secret_reached, http, nonce_of

from ztmon import core, web

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")

ROOT = Path(__file__).resolve().parent.parent
HELPER = Path(__file__).resolve().parent / "ps" / "handshake.ps1"
SCRIPTS = ("launch.ps1", "restart.ps1")
KNOWN_HMAC = "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"


def handshake(port: int, key: str = KEY) -> dict:
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(HELPER),
         "-Repo", str(ROOT), "-Port", str(port), "-Key", key],
        capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"PowerShell failed:\n{proc.stdout}\n{proc.stderr}"
    return json.loads(proc.stdout.strip())


@pytest.fixture
def stranger():
    made = []

    def start(respond):
        made.append(Stranger(respond))
        return made[-1]
    yield start
    for one in made:
        one.close()


def test_a_listener_that_proves_it_holds_the_key_is_accepted(stranger):
    listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, nonce_of(req))))
    result = handshake(listener.port)
    for script in SCRIPTS:
        assert result[script]["state"] == "ours", script
        # without a key to check against, nothing can be proved, so nothing is assumed
        assert result[script]["withoutKey"] == "stranger", script
    # even to the real thing, the check itself sends only the question
    assert_nothing_secret_reached(listener)
    asked = [r for r in listener.received if r.startswith(b"GET /hello?n=")]
    assert len(asked) == 2                                   # one per script; none for the keyless check
    for request in asked:
        assert re.fullmatch(r"[0-9a-f]{32}", nonce_of(request))
        assert f"Host: 127.0.0.1:{listener.port}".encode() in request
    assert nonce_of(asked[0]) != nonce_of(asked[1])


@pytest.mark.parametrize("name", ["a fixed answer", "the nonce echoed back", "the right key for another port",
                                  "another key", "a login page", "a refusal", "a redirect", "not http", "silence"])
def test_a_listener_that_cannot_is_refused_and_sent_nothing(stranger, name):
    listener = stranger(IMPOSTORS[name])
    result = handshake(listener.port)
    for script in SCRIPTS:
        assert result[script]["state"] == "stranger", script
        assert result[script]["withoutKey"] == "stranger", script
    listener.wait_for(2)
    assert_nothing_secret_reached(listener)


def test_a_right_answer_for_the_wrong_nonce_is_refused(stranger):
    """A recorded answer replayed: correct key, correct port, an earlier nonce."""
    listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, "0" * 32)))
    result = handshake(listener.port)
    assert [result[s]["state"] for s in SCRIPTS] == ["stranger", "stranger"]
    assert_nothing_secret_reached(listener)


def test_a_port_nobody_listens_on_is_free():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    result = handshake(port)
    for script in SCRIPTS:
        assert result[script]["state"] == "free" and result[script]["withoutKey"] == "free", script


def test_the_scripts_compute_the_same_hashes_as_python_and_make_good_nonces(stranger):
    listener = stranger(IMPOSTORS["a refusal"])
    result = handshake(listener.port)
    for script in SCRIPTS:
        assert result[script]["hmac"] == KNOWN_HMAC == web._mac("key", "The quick brown fox jumps over the lazy dog")
        first, second = result[script]["nonces"]
        assert re.fullmatch(r"[0-9a-f]{32}", first) and re.fullmatch(r"[0-9a-f]{32}", second) and first != second
    assert result["launch.ps1"] != result["restart.ps1"]     # different nonces: not one cached answer


def test_the_launchers_ticket_signs_in_to_the_real_checks_once_and_only_on_its_port(stranger):
    listener = stranger(IMPOSTORS["a refusal"])
    port = listener.port
    made = handshake(port)["launch.ps1"]
    ticket = made["ticket"]
    stamp, nonce, signed = ticket.split(".")
    assert re.fullmatch(r"[0-9]{13}", stamp) and re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert signed == web._mac(KEY, f"zts-ticket|{port}|{stamp}|{nonce}")
    assert abs(int(stamp) - made["madeAtMs"]) < 5000 and abs(int(stamp) / 1000 - time.time()) < 120
    assert KEY not in ticket

    def dashboard(on_port):
        app = Flask(f"dash-{on_port}")
        app.add_url_rule("/", "index", lambda: "dashboard")
        web.protect(app, on_port, key=KEY)
        return app.test_client()

    here, elsewhere = dashboard(port), dashboard(port + 1)
    assert elsewhere.get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port + 1}"}).status_code == 401
    first = here.get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port}"})
    assert first.status_code == 302 and KEY not in first.headers["Set-Cookie"]
    again = here.application.test_client().get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port}"})
    assert again.status_code == 401


# ------------------------------------------------- what the scripts contain
def statements_after_param(name: str) -> list[str]:
    text = (ROOT / name).read_text(encoding="ascii")
    body = text[re.search(r"^param\(.*?^\)", text, re.S | re.M).end():]
    return [line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith("#")]


@pytest.mark.parametrize("name", SCRIPTS)
def test_the_module_path_is_pinned_before_anything_else_runs(name):
    first = statements_after_param(name)[0]
    assert first == ("$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + "
                     "'\\WindowsPowerShell\\Modules;' + $PSHOME + '\\Modules'")


def test_the_launcher_never_puts_the_key_anywhere_it_could_leak():
    text = (ROOT / "launch.ps1").read_text(encoding="ascii")
    assert "?k=" not in text and "X-ZTS-Key" not in text
    # the key is only ever an argument to the two functions that hash with it
    uses = [line.strip() for line in text.splitlines() if re.search(r"\$key\b", line, re.I)
            and not line.strip().startswith("#")]
    allowed = r"Test-Dashboard|New-Ticket|Read-AccessKey|Get-HmacHex|HMACSHA256|param\(|-not \$key"
    for line in uses:
        assert re.search(allowed, line, re.I), line
    # the browser is started only after the listener has proved itself
    gate = text.index("if ($state -ne 'ours') {")
    assert text.index("New-Ticket -Port $port") > gate
    for started in re.finditer(r"^\s*Start-Process", text, re.M):
        assert started.start() > gate


def test_restart_sends_the_key_only_after_the_challenge():
    text = (ROOT / "restart.ps1").read_text(encoding="ascii")
    assert "?k=" not in text and text.count("'X-ZTS-Key'") == 1
    loop = text[text.index("while ((Get-Date) -lt $deadline)"):]
    check, refuse, send = (loop.index(part) for part in (
        "$listener = Test-Dashboard -Port 5055 -Key $key", "if ($listener -ne 'ours') {", "'X-ZTS-Key' = $key"))
    assert check < refuse < send
    # the branch that refuses leaves the loop body before the key is used
    refusal = loop[refuse:send]
    assert "continue" in refusal and "the access key was not sent" in refusal
