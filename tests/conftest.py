"""Shared test setup.

Every test runs against a throwaway state folder. The fixtures are synthetic,
and must never land in a real alert history, allowlist or access key.
"""
import os
import sys
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="ztsentinel-tests-")
os.environ["ZTSENTINEL_DATA"] = _TMP
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import copy  # noqa: E402

import pytest  # noqa: E402

from ztmon import core, firewall  # noqa: E402

assert str(core.DATA) == _TMP, "tests must not touch real state"

# Addresses here are from ranges reserved for documentation and private use;
# the network id is made up.
NWID = "1234567890abcdef"
ZT_IP = "10.10.10.201"
LAN_IP = "192.168.50.20"
PEER = "10.10.10.55"

BASE = {
    "ok": True,
    "host": "TESTPC",
    "localIps": [LAN_IP, ZT_IP, "127.0.0.1"],
    "ztInterfaces": [{"name": "ZT", "ifIndex": 77, "nwid": NWID, "ips": [ZT_IP],
                      "nets": [f"{ZT_IP}/24"], "profile": "Public"}],
    "firewall": [{"profile": "Public", "enabled": True, "inbound": "NotConfigured",
                  "effectiveInbound": "BlockInbound"}],
    "firewallAllowPorts": [], "firewallWideAllows": [], "firewallRulesScanned": True,
    "tcp": [], "failedLogons": [], "netLogons": [], "smbSessions": [],
}


@pytest.fixture
def snap():
    return copy.deepcopy(BASE)


@pytest.fixture(autouse=True)
def clean_state():
    """Start every test with an empty allowlist and history, and working notifications."""
    from ztmon import firewall, threat
    threat._toast_state["failed"] = 0
    firewall._cache.update(at=0.0, rules=[], off=[], error=None)
    for path in (core.ALLOWLIST, core.EVENTS_LOG, core.ALERTS_LOG,
                 core.DATA / "trusted_sources.json", core.DATA / "firewall-off.json"):
        try:
            path.unlink()
        except OSError:
            pass


SENTINEL_KEY = "k" * 43


@pytest.fixture
def sentinel(monkeypatch):
    """The sentinel dashboard's test client and the headers that unlock it.

    Nothing here may touch the real machine: the firewall listings and
    switch, the notification and the background collector are all replaced.
    """
    import sentinel_app
    from ztmon import web
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", list)
    monkeypatch.setattr(sentinel_app.firewall, "_read_rules", lambda names: [])

    def no_switch(name, on):
        raise AssertionError("a test reached the real firewall switch")
    monkeypatch.setattr(sentinel_app.firewall, "_switch_rule", no_switch)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, message: True)
    monkeypatch.setattr(sentinel_app, "_blocks", [])
    monkeypatch.setattr(sentinel_app, "_blocks_at", 0.0)
    monkeypatch.setattr(sentinel_app, "_advice", None)
    monkeypatch.setattr(sentinel_app, "_questions", {})
    monkeypatch.setattr(sentinel_app, "_advisor_seen", {})
    monkeypatch.setattr(sentinel_app, "_advisor_wanted", None)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])
    monkeypatch.setattr(sentinel_app.detector, "seen", {})
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", {"ok": False, "fatal": "starting up", "errors": {}})
    if not sentinel_app.app.config.get("_ZTS_PROTECTED"):
        web.protect(sentinel_app.app, 5055, key=SENTINEL_KEY)
        sentinel_app.app.config["_ZTS_PROTECTED"] = True
    client = sentinel_app.app.test_client()
    headers = {"Host": "127.0.0.1:5055", web.HEADER: SENTINEL_KEY}
    return client, headers


@pytest.fixture
def analyse():
    from ztmon.threat import Detector

    def run(snapshot):
        return Detector(notify=False).analyse(snapshot)
    return run


@pytest.fixture
def real_program_states():
    """Ask for this to test firewall._program_states itself."""
    return firewall._program_states


@pytest.fixture(autouse=True)
def _no_program_check(request, monkeypatch):
    """Unit tests do not start PowerShell to look at programs on this PC."""
    if ("real_program_states" not in request.fixturenames
            and not request.node.get_closest_marker("integration")):
        monkeypatch.setattr(firewall, "_program_states", lambda paths: {})
    yield
    if firewall._looker:
        firewall._looker.join(60)
    firewall._programs.clear()
    firewall._stalled.clear()
