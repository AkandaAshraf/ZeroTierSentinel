"""Detection-rule regressions.

Two kinds of guard: false alarms that must stay quiet (this PC's own address
read as an intruder, a firewall-blocked port read as reachable), and real
signals that must keep firing however the input is dressed up.
"""
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon.threat import Detector

WHEN = "2030-01-01T12:00:00"


def has(events, severity, fragment):
    return [e for e in events
            if e["severity"] == severity and fragment.lower() in e["title"].lower()]


def failures(src, n=1, user="alice", **extra):
    return [dict({"srcIp": src, "user": user, "logonType": "3", "time": WHEN}, **extra)] * n


# ----------------------------------------------------------- failed sign-ins
def test_brute_force_over_zerotier_is_critical(snap, analyse):
    snap["failedLogons"] = failures(PEER, 8)
    assert has(analyse(snap), "critical", "failed sign-in")


def test_single_failure_over_zerotier_is_critical(snap, analyse):
    snap["failedLogons"] = failures(PEER, 1)
    assert has(analyse(snap), "critical", "over ZeroTier")


def test_two_failures_from_lan_neighbour_warn(snap, analyse):
    snap["failedLogons"] = failures("192.168.50.77", 2, user="admin")
    assert has(analyse(snap), "warning", "failed sign-in")


def test_keyboard_failures_stay_local(snap, analyse):
    snap["failedLogons"] = failures("-", 8, workstation="-", logonType="2")
    events = analyse(snap)
    assert has(events, "warning", "keyboard")
    assert not has(events, "critical", "")


def test_own_address_is_self_originated(snap, analyse):
    snap["failedLogons"] = failures(LAN_IP, 9)
    events = analyse(snap)
    assert has(events, "info", "self-originated")
    assert not has(events, "critical", "") and not has(events, "warning", "")


def test_own_address_in_ipv4_mapped_form_is_still_self(snap, analyse):
    # Windows logs the same address as ::ffff:a.b.c.d on some code paths.
    snap["failedLogons"] = failures(f"::ffff:{LAN_IP}", 9)
    events = analyse(snap)
    assert has(events, "info", "self-originated")
    assert not has(events, "critical", "")


def test_allowlisted_peer_in_mapped_form_stays_quiet(snap, analyse):
    from ztmon import core
    core.save_allowlist({"ips": [PEER], "users": []})
    # a few mistyped passwords; a burst is not silenced (see test_evasion.py)
    snap["failedLogons"] = failures(f"::ffff:{PEER}", 4)
    assert not [e for e in analyse(snap) if e["kind"] == "failed-logon"]


def test_peer_on_a_wide_zerotier_network_is_recognised(snap, analyse):
    # A /16 network: the peer shares the mesh but not this PC's /24.
    snap["ztInterfaces"][0]["nets"] = [f"{ZT_IP}/16"]
    snap["failedLogons"] = failures("10.10.99.7", 1)
    assert has(analyse(snap), "critical", "over ZeroTier")


def test_lan_ipv6_link_local_is_not_mistaken_for_zerotier(snap, analyse):
    # Every adapter has an fe80:: address; sharing that range proves nothing.
    snap["ztInterfaces"][0]["ips"].append("fe80::1234:5678:9abc:def0")
    snap["ztInterfaces"][0]["nets"].append("fe80::1234:5678:9abc:def0/64")
    snap["failedLogons"] = failures("fe80::aaaa:bbbb:cccc:dddd", 1)
    events = analyse(snap)
    assert not has(events, "critical", "")
    assert not [e for e in events if "over ZeroTier" in e["title"]]


def test_hostile_account_name_is_cleaned(snap, analyse):
    nasty = "bob\u202e\x07\r\n" + "A" * 500
    snap["failedLogons"] = failures(PEER, 2, user=nasty)
    event = has(analyse(snap), "critical", "failed sign-in")[0]
    assert "\u202e" not in event["detail"] and "\x07" not in event["detail"]
    assert "\n" not in event["detail"]
    assert len(event["detail"]) < 400


# ------------------------------------------------------- successful sign-ins
def test_remote_logon_over_zerotier_is_critical(snap, analyse):
    snap["netLogons"] = [{"srcIp": PEER, "user": "alice", "logonType": "3", "time": WHEN}]
    assert has(analyse(snap), "critical", "SUCCEEDED")


def test_own_machine_account_is_noise(snap, analyse):
    # from this PC's own address, or with no address: Windows signing in to
    # itself. From anywhere else it is reported (see test_evasion.py).
    snap["netLogons"] = [{"srcIp": LAN_IP, "user": "TESTPC$", "logonType": "3", "time": WHEN},
                         {"srcIp": "-", "user": "TESTPC$", "logonType": "3", "time": WHEN,
                          "remoteCaller": True}]
    assert not [e for e in analyse(snap) if e["kind"] == "remote-logon"]


def test_other_dollar_account_is_reported(snap, analyse):
    # Skipping every name ending in "$" would hide an intruder called "svc$".
    snap["netLogons"] = [{"srcIp": PEER, "user": "svc$", "logonType": "3", "time": WHEN}]
    assert has(analyse(snap), "critical", "SUCCEEDED")


def test_logon_with_missing_fields_does_not_crash(snap, analyse):
    snap["netLogons"] = [{"srcIp": PEER, "user": None, "logonType": None, "time": None}]
    assert has(analyse(snap), "critical", "SUCCEEDED")


# ------------------------------------------------------------ connections
def test_peer_connected_to_rdp_is_critical(snap, analyse):
    snap["tcp"] = [
        {"state": "Listen", "local": ZT_IP, "lport": 3389, "proc": "System"},
        {"state": "Established", "local": ZT_IP, "lport": 3389, "remote": PEER,
         "rport": 51000, "proc": "svchost", "onZt": True, "ztNwid": NWID},
    ]
    assert has(analyse(snap), "critical", "peer connected")


def test_outbound_session_is_not_an_intrusion(snap, analyse):
    snap["tcp"] = [
        {"state": "Established", "local": ZT_IP, "lport": 52044, "remote": PEER,
         "rport": 22, "proc": "ssh", "onZt": True, "ztNwid": NWID},
    ]
    assert not [e for e in analyse(snap) if e["kind"] == "zt-inbound"]


def test_smb_session_from_peer_is_critical(snap, analyse):
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "OTHERPC\\bob",
                            "numOpens": 3, "onZt": True}]
    assert has(analyse(snap), "critical", "File-share session")


# ------------------------------------------------------- exposure posture
def listener(port):
    return [{"state": "Listen", "local": ZT_IP, "lport": port, "proc": "System"}]


def test_port_opened_by_a_rule_warns(snap, analyse):
    snap["tcp"] = listener(3389)
    snap["firewallAllowPorts"] = [{"port": 3389, "profiles": ["Public"],
                                   "rule": "Remote Desktop (TCP-In)"}]
    assert has(analyse(snap), "warning", "reachable over ZeroTier")


def test_firewall_off_means_reachable(snap, analyse):
    snap["tcp"] = listener(445)
    snap["firewall"][0]["enabled"] = False
    assert has(analyse(snap), "warning", "reachable over ZeroTier")


def test_blocked_port_is_only_a_note(snap, analyse):
    snap["tcp"] = listener(445)
    events = analyse(snap)
    assert has(events, "info", "firewall blocks it")
    assert not has(events, "warning", "")


def test_unscanned_rules_are_reported_as_unconfirmed(snap, analyse):
    snap["tcp"] = listener(445)
    snap["firewallRulesScanned"] = False
    assert has(analyse(snap), "info", "listening on a ZeroTier interface")


def test_port_allowed_only_from_one_host_names_who(snap, analyse):
    snap["tcp"] = listener(3389)
    snap["firewallAllowPorts"] = [{"port": 3389, "profiles": ["Public"],
                                   "rule": "RDP from one address",
                                   "remoteAddresses": ["203.0.113.9"]}]
    hits = [e for e in analyse(snap)
            if e["kind"] == "exposure" and "only from 203.0.113.9" in e["detail"]]
    assert hits


def test_wildcard_listener_without_zerotier_is_not_exposure(snap, analyse):
    snap["ztInterfaces"] = []
    snap["tcp"] = [{"state": "Listen", "local": "::", "lport": 445, "proc": "System"}]
    assert not [e for e in analyse(snap) if e["kind"] == "exposure"]


# --------------------------------------------------- wide inbound allow rules
def wide(**over):
    rule = {"rule": "Example VPN allow UPnP", "name": "{abc}", "profiles": ["Private", "Public"],
            "protocol": "UDP", "owner": "", "package": ""}
    rule.update(over)
    return [rule]


def test_unscoped_rule_on_public_warns(snap, analyse):
    snap["firewallWideAllows"] = wide()
    assert has(analyse(snap), "warning", "inbound allowed without a request")


def test_app_container_rule_is_a_note(snap, analyse):
    snap["firewallWideAllows"] = wide(owner="S-1-5-21-1-2-3-1001", protocol="Any")
    events = analyse(snap)
    assert has(events, "info", "inbound allowed without a request")
    assert not has(events, "warning", "")


def test_private_only_rule_is_silent(snap, analyse):
    snap["firewallWideAllows"] = wide(profiles=["Domain", "Private"])
    assert not [e for e in analyse(snap) if e["kind"] == "inbound-rule"]


def test_rule_scoped_to_one_unreachable_host_is_a_note(snap, analyse):
    snap["firewallWideAllows"] = wide(remoteAddresses=["10.200.200.250"])
    events = analyse(snap)
    assert has(events, "info", "inbound allowed without a request")
    assert not has(events, "warning", "")


def test_rule_scoped_to_the_zerotier_subnet_still_warns(snap, analyse):
    snap["firewallWideAllows"] = wide(remoteAddresses=["10.10.10.0/24"])
    assert has(analyse(snap), "warning", "inbound allowed without a request")


def test_rule_scoped_to_a_block_containing_zerotier_still_warns(snap, analyse):
    # 10.0.0.0/8 starts outside the ZeroTier /24 but contains all of it.
    for spec in ("10.0.0.0/8", "10.0.0.0/255.0.0.0", "10.10.0.1-10.10.200.1", "LocalSubnet"):
        snap["firewallWideAllows"] = wide(remoteAddresses=[spec])
        assert has(Detector(notify=False).analyse(snap), "warning", "inbound allowed"), spec


def test_unparseable_scope_is_treated_as_open(snap, analyse):
    snap["firewallWideAllows"] = wide(remoteAddresses=["???"])
    assert has(analyse(snap), "warning", "inbound allowed without a request")


# ----------------------------------------------------------- alert memory
def test_same_finding_alerts_once_while_present(snap):
    det = Detector(notify=False)
    snap["failedLogons"] = failures(PEER, 2)
    first = det.analyse(snap)
    second = det.analyse(snap)
    assert first[0].get("new") and not second[0].get("new")


def test_finding_that_returns_later_alerts_again(snap):
    det = Detector(notify=False)
    # Negative, not zero: Windows clocks can return the same reading twice in
    # a row, and "forgotten at once" must not depend on the clock ticking.
    det.REARM_AFTER = -1.0
    snap["failedLogons"] = failures(PEER, 2)
    assert det.analyse(snap)[0].get("new")
    snap["failedLogons"] = []
    det.analyse(snap)                      # gone: forgotten
    snap["failedLogons"] = failures(PEER, 2)
    assert det.analyse(snap)[0].get("new")  # back: alerts again


def test_malformed_rows_do_not_crash_the_detector(snap, analyse):
    from ztmon.core import normalise_snapshot
    snap.update({"tcp": ["junk", 5, None], "failedLogons": [None, "x"],
                 "netLogons": {"srcIp": 7}, "smbSessions": [[]],
                 "firewallWideAllows": ["x"], "firewall": [3]})
    analyse(normalise_snapshot(snap))
