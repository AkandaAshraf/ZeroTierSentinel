"""The demo server (tests/demo.py): its invented snapshot really produces the
findings it is meant to show, contains nothing but reserved and made-up
addresses, and its fakes keep the dashboards away from the machine.
"""
import ipaddress
import json
import re
import subprocess
import sys

import demo
import pytest

from ztmon import core
from ztmon.threat import Detector

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

# (severity, kind, title) of what the demo is meant to show
INTENDED = [
    ("critical", "zt-inbound", "ZeroTier peer connected to RDP"),
    ("critical", "remote-logon", "Remote sign-in SUCCEEDED as alex"),
    ("critical", "failed-logon", "8 failed sign-in attempts from 203.0.113.45"),
    ("warning", "zt-inbound", "ZeroTier peer connected to port 8080"),
    ("warning", "smb-session", "File-share session open from 192.168.77.40"),
    ("warning", "exposure", "RDP is reachable over ZeroTier"),
    ("warning", "inbound-rule", 'Inbound allowed without a request by "Demo Media Server"'),
    ("info", "exposure", "SMB / file sharing is listening, but the firewall blocks it"),
    ("info", "inbound-rule", 'Inbound allowed without a request by "Allow ping (ICMPv4-In)"'),
    ("info", "failed-logon", "1 failed sign-in attempt at the keyboard"),
    ("info", "failed-logon", "1 blank-password check by a web browser (msedge.exe)"),
]


def found(events):
    return {(e["severity"], e["kind"], e["title"]) for e in events}


def strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


@pytest.fixture
def demo_snap():
    return core.normalise_snapshot(demo.build_snapshot())


def test_the_snapshot_produces_every_intended_finding(demo_snap):
    events = Detector(notify=False).analyse(demo_snap)
    missing = [row for row in INTENDED if row not in found(events)]
    assert not missing, f"not raised: {missing}\nraised: {sorted(found(events))}"


def test_an_outbound_session_and_own_addresses_raise_nothing(demo_snap):
    events = Detector(notify=False).analyse(demo_snap)
    assert not [e for e in events if e["kind"] == "zt-inbound" and e["meta"]["port"] == 22]
    assert not [e for e in events if e["source"] in (demo.ZT_IP, demo.LAN_IP, demo.WG_IP)
                and e["kind"] != "exposure"]


def test_without_a_rule_scan_the_firewall_verdict_is_unconfirmed():
    snap = core.normalise_snapshot(demo.build_snapshot(include_firewall_rules=False))
    assert snap["firewallRulesScanned"] is False and snap["firewallWideAllows"] == []
    titles = {e["title"] for e in Detector(notify=False).analyse(snap)}
    assert "RDP is listening on a ZeroTier interface" in titles


def test_every_address_is_reserved_for_documentation_or_made_up():
    allowed = [ipaddress.ip_network(net) for net in demo.ALLOWED_NETS]
    data = {"snapshot": demo.build_snapshot(), "history": demo.history_events()}
    seen = 0
    for text in strings(data):
        for match in IPV4.findall(text):
            addr = ipaddress.ip_address(match)
            seen += 1
            assert (addr.is_loopback or addr.is_unspecified
                    or any(addr in net for net in allowed)), f"{match} in {text!r}"
        for token in re.split(r"[\s,/]+", text):
            try:
                addr6 = ipaddress.ip_address(token)
            except ValueError:
                continue
            if addr6.version == 6:
                assert addr6.is_loopback or addr6.is_unspecified, token
    assert seen > 20
    # and the reserved ranges really are the reserved ones
    assert {"203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"} <= set(demo.ALLOWED_NETS)


def test_ids_and_names_are_the_invented_ones():
    snap = demo.build_snapshot()
    assert snap["host"] == "DESKTOP-DEMO"
    assert re.fullmatch(r"[0-9a-f]{16}", demo.NWID)
    for peer in snap["zt"]["peers"]:
        assert re.fullmatch(r"[0-9a-f]{10}", peer["address"])
    accounts = {s["account"] for s in snap["logonSessions"]} | {snap["currentUser"]}
    assert all(a.startswith("DESKTOP-DEMO\\") for a in accounts)
    json.dumps(snap)   # plain data, as the collector's JSON would be


def test_the_keys_the_vpn_detection_reads_are_present():
    snap = demo.build_snapshot()
    adapters = {a["description"]: a for a in snap["netAdapters"]}
    for row in snap["netAdapters"]:
        assert set(row) == {"name", "description", "status", "ifIndex", "ips", "defaultRoute"}
        assert isinstance(row["ips"], list) and isinstance(row["defaultRoute"], bool)
    assert adapters["WireGuard Tunnel"]["status"] == "Up"
    assert adapters["WireGuard Tunnel"]["defaultRoute"] is True
    assert adapters["Tailscale Tunnel"]["status"] == "Disconnected"
    assert adapters["ZeroTier Virtual Port"]["ips"] == [demo.ZT_IP]
    assert {"Up", "Disconnected"} == {a["status"] for a in snap["netAdapters"]
                                      if a["name"] in ("Ethernet", "Wi-Fi")}
    for row in snap["vpnConnections"]:
        assert set(row) == {"name", "server", "status", "tunnelType", "allUsers"}
    assert [v["status"] for v in snap["vpnConnections"]] == ["Disconnected"]
    assert all(set(s) == {"name", "displayName"} for s in snap["runningServices"])
    assert "Tailscale" in {s["name"] for s in snap["runningServices"]}


def test_history_entries_are_stored_and_read_back():
    for event in demo.history_events():
        core.append_event(event)
    stored = core.read_events()
    assert [e["title"] for e in stored] == [
        "3 failed sign-in attempts from 203.0.113.45", "ZeroTier peer connected to SSH"]


def test_the_sessions_dashboard_shows_the_demo(demo_snap, monkeypatch):
    import sessions_app
    monkeypatch.setattr(sessions_app.poller, "_snapshot", demo_snap)
    with sessions_app.app.test_request_context("/api/sessions"):
        state = sessions_app.api_sessions().get_json()
    assert state["ok"] and state["host"] == "DESKTOP-DEMO"
    inbound = {(r["remote"], r["lport"]) for r in state["established"]
               if r["direction"] == "inbound"}
    assert (demo.PEER_RDP, 3389) in inbound and (demo.LAN_PEER, 445) in inbound
    assert state["counts"]["byScope"]["zerotier"] == 3
    assert state["counts"]["logons"] == 3 and state["counts"]["smb"] == 1
    assert state["rdpEvents"] and state["smbOpenFiles"] and state["userSessions"]


def test_with_the_fakes_installed_the_dashboard_works_and_nothing_real_runs(sentinel, monkeypatch):
    import sentinel_app
    from ztmon import block, threat
    client, headers = sentinel
    installed = demo.patches(echo_toasts=False)
    for module, name, replacement in installed:
        monkeypatch.setattr(module, name, replacement)
    toasts = threat.toast
    poller = core.Poller(interval=5.0, on_snapshot=sentinel_app._on_snapshot,
                         firewall_rules_every=90)
    monkeypatch.setattr(sentinel_app, "poller", poller)

    # any attempt to reach the machine now fails loudly
    with pytest.raises(RuntimeError):
        core.run_powershell("'hello'")
    with pytest.raises(RuntimeError):
        subprocess.run([sys.executable, "--version"], check=False)

    poller._pass()      # one pass of the real loop, fed by the fake collector
    poller._pass()      # a pass without a rule scan keeps the firewall findings
    state = client.get("/api/state", headers=headers).get_json()
    assert state["ok"] and state["threatLevel"] == "critical"
    assert not [row for row in INTENDED if row not in found(state["events"])]
    assert state["zt"]["peerCount"] == 3 and state["zt"]["directPeers"] == 2
    assert [(c["remote"], c["lport"], c["direction"]) for c in state["ztConnections"]] == [
        (demo.PEER_WEB, 8080, "inbound"), (demo.PEER_RDP, 3389, "inbound"),
        (demo.PEER_WEB, 52110, "outbound")]

    # Block and unblock change the in-memory list only
    res = client.post("/api/block", headers=headers,
                      json={"action": "block", "ip": demo.PEER_RDP, "reason": "demo"})
    assert res.status_code == 200
    assert [b["ip"] for b in res.get_json()["blocked"]] == [demo.PEER_RDP]
    assert block.list_blocks()[0]["rule"] == f"ZTSentinel Block {demo.PEER_RDP}"
    refused = client.post("/api/block", headers=headers,
                          json={"action": "block", "ip": demo.ZT_IP})
    assert refused.status_code == 400      # the real refusals still apply
    res = client.post("/api/block", headers=headers,
                      json={"action": "unblock", "ip": demo.PEER_RDP})
    assert res.get_json()["blocked"] == []

    # the test notification and the block notification went to the fake
    assert client.post("/api/test-toast", headers=headers).get_json() == {"ok": True}
    assert any("Address blocked" in title for title, _ in toasts.shown)
    assert any("Test alert" in body for _, body in toasts.shown)

    # Trust works against the throwaway state folder
    res = client.post("/api/allowlist", headers=headers,
                      json={"action": "add", "bucket": "ips", "value": demo.KNOCKER})
    assert res.get_json()["allowlist"]["ips"] == [demo.KNOCKER]
    poller._pass()
    state = client.get("/api/state", headers=headers).get_json()
    # trust takes the critical alert away, but eight failures in a few minutes
    # is a burst, and trust does not silence a burst: it stays as a warning
    left = [e for e in state["events"] if e["source"] == demo.KNOCKER]
    assert [(e["severity"], e["title"]) for e in left] == [
        ("warning", f"8 failed sign-in attempts from trusted address {demo.KNOCKER}")]


def test_the_pretend_ai_helper_answers_and_takes_a_choice(sentinel, monkeypatch):
    import threading

    import sentinel_app
    client, headers = sentinel
    poller = core.Poller(interval=5.0, on_snapshot=sentinel_app._on_snapshot)
    monkeypatch.setattr(sentinel_app, "poller", poller)
    for module, name, replacement in demo.patches(echo_toasts=False):
        monkeypatch.setattr(module, name, replacement)
    poller._pass()
    key = client.get("/api/state", headers=headers).get_json()["events"][0]["key"]
    assert client.post("/api/ask", headers=headers, json={"key": key}).status_code == 200
    assert client.post("/api/ask", headers=headers, json={"key": "summary"}).status_code == 200
    assert client.post("/api/advisor/choose", headers=headers, json={"preset": "codex"}).status_code == 200

    stop = threading.Event()
    helper = threading.Thread(target=demo.demo_advisor, args=(sentinel_app, stop), daemon=True)
    helper.start()
    try:
        for _ in range(40):
            state = client.get("/api/state", headers=headers).get_json()
            if all(q["state"] == "answered" for q in state["questions"]):
                break
            stop.wait(0.25)
    finally:
        stop.set()
        helper.join(5)
    assert state["advisor"]["running"] and state["advisor"]["preset"] == "codex"
    assert {q["key"]: q["provider"] for q in state["questions"]} == {key: "codex", "summary": "codex"}
    assert "invented demo text" in next(q["text"] for q in state["questions"] if q["key"] == key)
    assert state["advice"]["text"] == demo.DEMO_ANSWERS["summary"]
