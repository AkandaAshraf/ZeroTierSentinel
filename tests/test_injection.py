"""Nothing from the outside world may ever become PowerShell code.

Alert text carries account names taken straight from the Security log, which
whoever is failing to sign in gets to choose. These tests pin down that such
text reaches PowerShell only as data.
"""
import sys

import pytest

from ztmon import block, core, threat

PAYLOADS = [
    "$(Set-Content -Path $env:ZTS_CANARY -Value pwned)",
    "`$(calc)`",
    "'; Set-Content -Path $env:ZTS_CANARY -Value pwned; '",
    "\u2019; Set-Content -Path $env:ZTS_CANARY -Value pwned; \u2018",   # smart quotes
    '"@\nSet-Content -Path $env:ZTS_CANARY -Value pwned\n@"',
    "a\x00b",
]

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")


@pytest.fixture
def captured(monkeypatch):
    calls = []

    class Done:
        returncode, stdout, stderr = 0, "ok", ""

    def fake(script, values=None, timeout=30):
        calls.append((script, dict(values or {})))
        return Done()

    monkeypatch.setattr(threat, "run_powershell", fake)
    monkeypatch.setattr(block, "run_powershell", fake)
    return calls


@pytest.mark.parametrize("payload", PAYLOADS)
def test_toast_text_never_enters_the_script(captured, payload):
    threat.toast(f"alert {payload}", f"{payload} failed to sign in")
    script, values = captured[0]
    assert script == threat._TOAST_SCRIPT           # the script is a constant
    assert "Set-Content" not in script and "calc" not in script
    assert set(values) == {"ZTS_TOAST_TITLE", "ZTS_TOAST_BODY", "ZTS_TOAST_APP"}


@pytest.mark.parametrize("payload", PAYLOADS)
def test_block_reason_never_enters_the_script(captured, payload):
    block.block("203.0.113.5", reason=payload)
    script, values = captured[0]
    assert script == block._BLOCK
    assert values["ZTS_IP"] == "203.0.113.5"
    assert values["ZTS_RULE"] == "ZTSentinel Block 203.0.113.5"


@pytest.mark.parametrize("bad", ["203.0.113.5'; calc; '", "203.0.113.5 -Enabled False",
                                 "$(calc)", "203.0.113.0/24", "", None, 5, ["203.0.113.5"]])
def test_block_refuses_anything_that_is_not_one_address(captured, bad):
    with pytest.raises(block.BlockError):
        block.block(bad)
    assert not captured


@windows_only
@pytest.mark.parametrize("payload", PAYLOADS[:5])
def test_powershell_treats_values_as_data_for_real(tmp_path, payload):
    """Run real PowerShell: the payload must come back verbatim and run nothing."""
    canary = tmp_path / "canary.txt"
    proc = core.run_powershell(
        "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; "
        "$t = [System.Security.SecurityElement]::Escape([string]$env:ZTS_VALUE); "
        "'<text>' + $t + '</text>'",
        {"ZTS_VALUE": payload, "ZTS_CANARY": str(canary)})
    assert proc.returncode == 0
    assert not canary.exists(), "the payload was executed"
    assert "Set-Content" in proc.stdout or "calc" in proc.stdout   # echoed back as text


def test_events_fire_toasts_through_the_safe_path(captured, snap, monkeypatch):
    # run the toast inline instead of on a thread so the call is observable
    monkeypatch.setattr(threat, "_toast_async", threat.toast)
    snap["failedLogons"] = [{"srcIp": "10.10.10.55", "user": PAYLOADS[0],
                             "logonType": "3", "time": "2030-01-01T12:00:00"}] * 2
    threat.Detector(notify=True).analyse(snap)
    assert captured, "a critical finding should raise a toast"
    for script, values in captured:
        assert script == threat._TOAST_SCRIPT
        assert "Set-Content" in values["ZTS_TOAST_BODY"]   # present only as data
