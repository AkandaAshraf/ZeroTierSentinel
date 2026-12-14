"""What the collector hands the newer rules, checked on the real machine.

Nothing here may assume what the machine has: no ZeroTier, no VPN, no
administrator rights, Windows Server or a laptop. Each probe either returns
its value in the promised type or says why not in `errors`.
"""
import ipaddress
import json
import os
import re
from pathlib import Path

import pytest

from ztmon import core, vpn
from ztmon.threat import Detector, classify_connection, dynamic_port_start, listening_ports

ROOT = Path(__file__).resolve().parent.parent
COLLECTOR = (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")
windows = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")


# ------------------------------------------------ the script itself (anywhere)
def test_sign_in_queries_decide_inside_the_query_what_uses_the_budget():
    # SYSTEM signs in thousands of times a day. Filtered after the read, those
    # used up the budget and the sign-in that mattered was never fetched.
    remote = COLLECTOR.split("function Get-RemoteLogonXPath", 1)[1].split("\n}", 1)[0]
    assert "EventID=4624" in remote
    assert "Data[@Name='TargetUserSid']!='S-1-5-18'" in remote
    assert "Data[@Name='TargetUserSid']!='S-1-5-7'" in remote
    for logon_type in ("3", "10", "7", "8"):
        assert f"Data[@Name='LogonType']='{logon_type}'" in remote
    assert "Data[@Name='SubjectUserSid']='S-1-0-0'" in remote
    failed = COLLECTOR.split("function Get-FailedLogonXPath", 1)[1].split("\n}", 1)[0]
    assert "EventID=4625" in failed and "LogonType" not in failed     # every failure, whatever its type
    assert COLLECTOR.count("Read-SecurityEvents (Get-") == 2          # each with its own budget


def test_every_probe_the_newer_rules_need_is_guarded():
    # one probe failing must cost that probe, not the pass
    for probe, note in (("@(Get-NetNeighbor ", "ztNeighbors"),
                        ("@(netsh interface portproxy show all)", "portProxies"),
                        ("@(auditpol /get", "auditPolicy"), ("@(Get-NetTCPConnection ", "tcp")):
        at = COLLECTOR.index(probe)
        handler = re.compile(r"\n\s*\} catch \{([^\n]*)").search(COLLECTOR, at)
        assert handler and f"Note '{note}'" in handler.group(1), probe
        assert "try {" in COLLECTOR[COLLECTOR.rfind("\n\n", 0, at):at] or \
            COLLECTOR.rfind("try {", 0, at) > COLLECTOR.rfind("} catch", 0, at), probe


def test_posture_is_read_on_audit_passes_only():
    # these cost a process each and change when software is installed, not by the minute
    start = COLLECTOR.index("portproxy")
    guard = COLLECTOR.rfind("if ($IncludeFirewallRules)", 0, start)
    assert guard != -1
    for probe in ("portproxy", "auditpol", "Get-NetTCPSetting"):
        assert COLLECTOR.index(probe) > guard, probe


# ------------------------------------------------------- the real collector
@pytest.fixture(scope="module")
def snapshot():
    return core.run_collector(lookback_minutes=60, max_events=50)


@pytest.fixture(scope="module")
def audited():
    return core.run_collector(lookback_minutes=5, max_events=5, include_firewall_rules=True)


def whole(value):
    return isinstance(value, int) and not isinstance(value, bool)


@windows
@pytest.mark.integration
def test_the_event_log_service_accepts_both_sign_in_queries():
    from test_powershell import run_helper
    r = run_helper("logon_queries.ps1", "-Repo", str(ROOT))
    assert r["plain"] is True and r["broken"] is False and r["unknownFunction"] is False, \
        "the check cannot tell a good query from a bad one on this machine"
    assert r["failed"]["accepted"] is True, r["failed"]["xpath"]
    assert r["remote"]["accepted"] is True, r["remote"]["xpath"]
    assert "3600000" in r["failed"]["xpath"] and "3600000" in r["remote"]["xpath"]
    assert r["leaf"] == ["svchost.exe", "", "", "sshd.exe"]


@windows
@pytest.mark.integration
def test_a_plain_pass_carries_the_new_keys_in_their_types(snapshot):
    assert snapshot.get("ok") is True, snapshot.get("fatal")
    assert snapshot["auditPass"] is False
    for key in ("auditPolicy", "dynamicPortStart"):
        assert key not in snapshot, f"{key} belongs to audit passes"
    assert snapshot["portProxies"] == []                     # not read: the poller carries the last audit's
    assert whole(snapshot["tcpTotal"]) and snapshot["tcpTotal"] >= len(
        [c for c in snapshot["tcp"] if c["state"] != "Listen"])
    assert isinstance(snapshot["tcpFlood"], bool)
    assert isinstance(snapshot["tcpRemoteCounts"], list)
    if not snapshot["tcpFlood"]:
        assert snapshot["tcpRemoteCounts"] == []             # counted only when rows were left out
    for row in snapshot["tcpRemoteCounts"]:
        assert set(row) == {"remote", "count"} and whole(row["count"])
    capped = snapshot["logonEventsCapped"]
    assert set(capped) == {"failed", "succeeded", "cap"} and capped["cap"] == 50
    assert isinstance(capped["failed"], bool) and isinstance(capped["succeeded"], bool)
    for key in ("firewallAllowPrograms", "firewallAllowOther", "firewallUnclassified",
                "firewallOwnedProfiles", "ztNeighbors"):
        assert isinstance(snapshot[key], list), key


@windows
@pytest.mark.integration
def test_listeners_name_the_program_that_owns_them(snapshot):
    listeners = [c for c in snapshot["tcp"] if c["state"] == "Listen"]
    assert listeners
    for row in listeners:
        assert "path" in row and (row["path"] is None or isinstance(row["path"], str))
        if row["pid"] == 4:
            assert row["path"] == "System"
    # other rows do not carry it: one lookup per listening process is all a pass can afford
    assert all("path" not in c for c in snapshot["tcp"] if c["state"] != "Listen")
    if not snapshot["elevated"]:
        return
    assert any(row["path"] and row["path"].lower().endswith(".exe") for row in listeners)


@windows
@pytest.mark.integration
def test_zerotier_neighbours_are_link_local_and_only_listed_with_zerotier(snapshot):
    if not snapshot["ztInterfaces"]:
        assert snapshot["ztNeighbors"] == [] and "ztNeighbors" not in snapshot["errors"]
    for row in snapshot["ztNeighbors"]:
        assert set(row) == {"ip", "nwid"}
        assert ipaddress.ip_address(row["ip"]).is_link_local and "%" not in row["ip"]


@windows
@pytest.mark.integration
def test_sign_in_rows_carry_what_the_rules_grade_them_by(snapshot):
    if not snapshot["elevated"]:
        # unreadable without administrator rights: said, and never shown as "none"
        assert "needs an elevated collector" in snapshot["errors"]["securityLog"]
        assert snapshot["logonEventsCapped"] == {"failed": False, "succeeded": False, "cap": 50}
        return
    for row in snapshot["failedLogons"]:
        assert {"id", "time", "user", "srcIp", "workstation", "logonType", "localCaller",
                "process", "callerOutsideWindows", "logonProcess"} <= set(row)
        assert whole(row["id"]) and isinstance(row["localCaller"], bool)
        assert isinstance(row["callerOutsideWindows"], bool)
    for row in snapshot["netLogons"]:
        assert {"id", "time", "user", "srcIp", "workstation", "logonType", "remoteCaller",
                "process", "logonProcess"} <= set(row)
        assert whole(row["id"]) and isinstance(row["remoteCaller"], bool)
        assert row["logonType"] in ("3", "7", "8", "10")
        if row["logonType"] in ("7", "10"):
            assert row["srcIp"] not in ("", "-")


@windows
@pytest.mark.integration
def test_an_audit_pass_reads_posture_or_says_why_not(audited):
    assert audited.get("ok") is True, audited.get("fatal")
    assert audited["auditPass"] is True
    proxies = audited["portProxies"]
    assert isinstance(proxies, list)
    for row in proxies:
        assert set(row) == {"listen", "lport", "connect", "cport"} and whole(row["lport"])
    start = audited["dynamicPortStart"]
    assert start is None or (whole(start) and 1024 <= start <= 65535)
    assert dynamic_port_start(audited) >= 1024
    policy = audited["auditPolicy"]
    if policy is None:
        # reading the audit policy needs administrator rights
        assert not audited["elevated"] or "auditPolicy" in audited["errors"]
    else:
        assert set(policy) == {"logonSuccess", "logonFailure"}
        assert all(v is None or isinstance(v, bool) for v in policy.values())


@windows
@pytest.mark.integration
def test_firewall_rules_are_classified_or_declared_unread(audited):
    lists = ("firewallAllowPorts", "firewallAllowPrograms", "firewallAllowOther", "firewallUnclassified")
    if not audited["elevated"]:
        # the filters cannot be read: nothing is guessed, and nothing is called blocked
        assert audited["firewallRulesScanned"] is False
        assert all(audited[key] == [] for key in lists) and audited["firewallOwnedProfiles"] == []
        assert "needs an elevated collector" in audited["errors"]["firewallWideAllows"]
        return
    assert audited["firewallRulesScanned"] is True and whole(audited["firewallRulesTotal"])
    for row in audited["firewallAllowPorts"]:
        assert whole(row["lo"]) and whole(row["hi"]) and 0 <= row["lo"] <= row["hi"] <= 65535
        assert isinstance(row["owned"], bool) and isinstance(row["program"], str)
        assert isinstance(row["profiles"], list) and isinstance(row["remoteAddresses"], list)
        assert ("port" in row) == (row["lo"] == row["hi"])
    for row in audited["firewallAllowPrograms"]:
        assert row["program"] and "%" not in row["program"] and isinstance(row["profiles"], list)
    for row in audited["firewallAllowOther"]:
        assert row["keyword"] and not row["keyword"].isdigit()
    for row in audited["firewallUnclassified"]:
        assert set(row) == {"rule", "profiles"}
    assert set(audited["firewallOwnedProfiles"]) <= {"Domain", "Private", "Public"}


@windows
@pytest.mark.integration
def test_real_snapshots_run_through_the_rules_and_both_classifiers(snapshot, audited):
    for snap in (snapshot, audited):
        classes = vpn.interface_classes(snap)
        assert all(row["class"] in ("zt", "vpn", "virtual", "lan") for row in classes.values())
        # every address an adapter holds is placed; loopback never is
        for adapter in snap["netAdapters"]:
            assert set(adapter["ips"]) <= set(classes)
        assert not any(ipaddress.ip_address(ip).is_loopback for ip in classes)
        listening = listening_ports(snap)
        for row in snap["tcp"][:300]:
            if row["state"] == "Established":
                how = classify_connection(row, listening, classes, dynamic_port_start(snap))
                assert how["via"] in ("zt", "vpn", "virtual", "lan", "other")
                assert how["direction"] in ("inbound", "outbound")
        events = Detector(notify=False).analyse(snap)
        json.dumps(events)
        for event in events:
            assert event["severity"] in ("critical", "warning", "info") and event["title"]
