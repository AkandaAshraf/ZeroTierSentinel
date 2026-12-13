"""OpenVPN and WireGuard, read from their own configuration.

For these two the sentinel goes past "there is another VPN": it reads which
tunnels exist, whether they start with Windows, and above all whether this
PC waits for other machines to connect in through one. Config files and
tunnel names are written by whoever set the VPN up, so they are hostile
input like any other.
"""
import json
import os
import sys
from pathlib import Path

import pytest

from ztmon import core, redact, threat, vpn

ROOT = Path(__file__).resolve().parent.parent
COLLECTOR = (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")
windows = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")

KEY_A = ("PeerAlphaKeyForTests" + "A" * 40)[:43] + "="
KEY_B = ("PeerBravoKeyForTests" + "B" * 40)[:43] + "="
OPENVPN_EXE = "C:\\Program Files\\OpenVPN\\bin\\openvpn.exe"
BIDI = chr(0x202E)


def config(lines, name="office", folder="user", file=None, blocks=(), too_big=False, unreadable=False):
    """A row as the collector sends it: each kept line as its words."""
    return {"folder": folder, "name": name, "file": file or f"{name}.ovpn",
            "lines": [vpn._words(line) if isinstance(line, str) else line for line in lines],
            "blocks": list(blocks), "tooBig": too_big, "unreadable": unreadable}


def process(config_arg, pid=4410, extra=""):
    return {"pid": pid, "path": OPENVPN_EXE,
            "commandLine": f'"{OPENVPN_EXE}" --config "{config_arg}" {extra}'.strip()}


def configs(*rows, procs=(), auto=False, **extra):
    snap = dict({"ok": True, "openvpnConfigs": list(rows), "openvpnProcesses": list(procs),
                 "openvpnAutoStart": auto}, **extra)
    return vpn.openvpn_configs(core.normalise_snapshot(snap))


def one(rows):
    assert len(rows) == 1, rows
    return rows[0]


def wg(tunnels=(), **fields):
    show = {k.replace("_", "-"): v for k, v in fields.items()}
    return {"ok": True, "wireguardTunnels": list(tunnels), "wgShow": show}


def tunnel(name="home", status="Running", start="Manual"):
    return {"name": name, "status": status, "startType": start}


# ------------------------------------------------------- what a config sets up
@pytest.mark.parametrize("lines", [
    ["server 10.8.0.0 255.255.255.0"],
    ["mode server", "tls-server"],
    ["server-bridge 10.8.0.4 255.255.255.0 10.8.0.50 10.8.0.100"],
    ["server-ipv6 fd00:8::/64"],
])
def test_a_server_config_waits_for_others(lines):
    cfg = one(configs(config(lines)))
    assert cfg["role"] == "server" and cfg["proto"] == "udp" and cfg["port"] == 1194   # OpenVPN's defaults
    assert cfg["clientAuth"] == "certificate" and cfg["strangersAnswered"] is True


def test_a_client_config_connects_out_and_says_where():
    cfg = one(configs(config(["client", "dev tun", "proto tcp-client", 'remote "vpn.example.net" 443',
                              "remote backup.example.net", "redirect-gateway def1"])))
    assert cfg["role"] == "client" and cfg["proto"] == "tcp" and cfg["clientAuth"] is None
    assert cfg["remotes"] == ["vpn.example.net:443", "backup.example.net"] and cfg["fullTunnel"] is True


def test_point_to_point_with_nowhere_to_call_waits_for_the_other_end():
    # no client, no server, no remote: it listens for whoever has the key
    cfg = one(configs(config(["dev tun", "ifconfig 10.4.0.1 10.4.0.2", "secret"])))
    assert cfg["role"] == "server" and cfg["clientAuth"] == "shared key" and cfg["strangersAnswered"] is False
    # and without a key or TLS nothing checks the other end at all
    bare = one(configs(config(["dev tun"], name="bare")))
    assert bare["role"] == "server" and bare["clientAuth"] == "none"
    # with no tunnel device OpenVPN will not start it at all, so it waits for nobody
    empty = one(configs(config([], name="empty")))
    assert empty["role"] == "client" and empty["readable"] is True and empty["remotes"] == []


def test_the_last_setting_wins_and_port_and_lport_count_in_order():
    assert one(configs(config(["mode server", "port 1194", "port 443"])))["port"] == 443
    # `port` sets both ends, so a later one replaces an earlier `lport`, and the other way round
    assert one(configs(config(["mode server", "lport 1195", "port 443"])))["port"] == 443
    assert one(configs(config(["mode server", "port 443", "lport 1195"])))["port"] == 1195
    # the collector sends each setting at its last place; repeated here, the result is the same
    assert one(configs(config(["mode server", "port 443", "lport 1195", "port 8443"])))["port"] == 8443
    assert one(configs(config(["mode server", "proto tcp", "proto udp6"])))["proto"] == "udp"
    assert one(configs(config(["mode server", "port 70000"])))["port"] == 1194      # not a port


def test_setting_names_and_values_are_matched_exactly_as_openvpn_does():
    # OpenVPN refuses "MODE" and "mode Server" outright; neither makes a server
    assert one(configs(config(["MODE server", "dev tun", "remote a.example"])))["role"] == "client"
    assert one(configs(config(["mode Server", "dev tun", "remote a.example"])))["role"] == "client"
    assert one(configs(config(["mode server", "verify-client-cert NONE"])))["clientAuth"] == "certificate"
    # a later `mode p2p` does not undo `server`, which sets server mode on its own
    assert one(configs(config(["server 10.8.0.0 255.255.255.0", "mode p2p"])))["role"] == "server"


@pytest.mark.parametrize("lines, auth", [
    (["verify-client-cert require"], "certificate"),
    (["verify-client-cert none"], "none"),
    (["verify-client-cert optional"], "none"),
    (["client-cert-not-required"], "none"),
    (["verify-client-cert none", "auth-user-pass-verify"], "password"),
    # a plugin may check a password, or do something else entirely
    (["verify-client-cert none", "plugin"], "plugin"),
    (["verify-client-cert none", "management-client-auth"], "control port"),
    (["verify-client-cert none", "plugin", "management-client-auth", "auth-user-pass-verify"], "password"),
    (["plugin", "management-client-auth"], "certificate"),
])
def test_how_a_server_checks_its_clients(lines, auth):
    assert one(configs(config(["mode server", "tls-server", *lines])))["clientAuth"] == auth


@pytest.mark.parametrize("gate", ["tls-auth", "tls-crypt", "tls-crypt-v2", "secret"])
def test_a_shared_key_leaves_strangers_without_an_answer(gate):
    # inline as a block, or named as a file: either way strangers get nothing
    assert one(configs(config(["mode server"], blocks=["ca", gate])))["strangersAnswered"] is False
    assert one(configs(config(["mode server", gate])))["strangersAnswered"] is False


@pytest.mark.parametrize("args, network, password", [
    ("0.0.0.0 7505", True, False),
    (":: 7505", True, False),
    ("192.168.50.20 7505", True, False),
    ("mgmt.example.net 7505", True, False),     # a name can resolve to anything
    ("127.0.0.1 7505", False, False),
    ("127.0.0.9 7505 pw.txt", False, True),
    ("::1 7505", False, False),
    ("localhost 7505 stdin", False, True),
])
def test_the_control_port_is_judged_by_where_it_listens(args, network, password):
    mgmt = one(configs(config(["client", f"management {args}"])))["management"]
    assert mgmt["network"] is network and mgmt["password"] is password and mgmt["port"] == 7505


def test_a_running_config_is_matched_by_its_place_in_the_folder():
    rows = configs(config(["mode server"], name="srv", folder="auto"),
                   config(["client"], name="srv", folder="user", file="sub\\srv.ovpn"),
                   config(["client"], name="laptop"),
                   procs=[process("C:\\Program Files\\OpenVPN\\config-auto\\srv.ovpn"),
                          process("laptop.ovpn", pid=4420)],
                   udp=[{"local": "0.0.0.0", "lport": 1194, "pid": 4410},
                        {"local": "0.0.0.0", "lport": 5353, "pid": 999}],
                   tcp=[{"local": "127.0.0.1", "lport": 25340, "pid": 4420, "state": "Listen"},
                        {"local": "127.0.0.1", "lport": 50000, "pid": 4420, "state": "Established"}])
    by_file = {(r["folder"], r["file"]): r for r in rows}
    assert by_file[("auto", "srv.ovpn")]["running"] is True
    assert by_file[("auto", "srv.ovpn")]["listening"] == ["0.0.0.0:1194/udp"]
    assert by_file[("auto", "srv.ovpn")]["program"] == OPENVPN_EXE
    # the same name in another folder: a full path tells them apart
    assert by_file[("user", "sub\\srv.ovpn")]["running"] is False
    # OpenVPN GUI changes into the folder and passes the bare name
    assert by_file[("user", "laptop.ovpn")]["running"] is True
    assert by_file[("user", "laptop.ovpn")]["listening"] == ["127.0.0.1:25340/tcp"]


def test_the_running_process_settings_override_the_file():
    # OpenVPN GUI adds its own control port, on loopback, after the config
    cfg = one(configs(config(["client", "management 0.0.0.0 7505"]),
                      procs=[process("office.ovpn", extra="--management 127.0.0.1 25340 stdin --management-hold")]))
    assert cfg["management"] == {"address": "127.0.0.1", "port": 25340, "password": True, "network": False}
    # a process started with its control port on the network says so too
    cfg = one(configs(config(["client"]), procs=[process("office.ovpn", extra="--management 0.0.0.0 7505")]))
    assert cfg["management"]["network"] is True and cfg["management"]["password"] is False


def test_only_config_auto_with_the_service_starting_automatically_starts_with_windows():
    assert one(configs(config(["client"], folder="auto"), auto=True))["autostart"] is True
    assert one(configs(config(["client"], folder="auto"), auto=False))["autostart"] is False
    assert one(configs(config(["client"], folder="system"), auto=True))["autostart"] is False


@pytest.mark.parametrize("row, reason", [
    (config([], too_big=True), "too big"),
    (config([], unreadable=True), "unreadable"),
    (config(["mode server"], unreadable=True), "unreadable"),      # whatever came with it
    (config(["client", "remote a.example", "config other.ovpn"]), "includes"),
    (config(["mode server", "config other.ovpn"]), "includes"),
])
def test_a_config_that_cannot_be_checked_is_unknown_never_a_client(row, reason):
    cfg = one(configs(row))
    assert cfg["role"] == "unknown" and cfg["reason"] == reason and cfg["clientAuth"] is None
    assert cfg["readable"] is (reason == "includes")


def test_lines_that_are_not_lines_are_skipped():
    assert vpn._settings(7) is None and vpn._settings("client") is None
    seen, remotes = vpn._settings([[], [7, "x"], "client", ["remote"], ["port", 1194, "443"], None])
    assert seen == {"client": [], "port": ["443"]} and remotes == [[]]


def test_hostile_config_files_are_cleaned_bounded_and_never_choose_the_id():
    markup = "<img src=x onerror=alert(1)>"
    nasty = f"evil{BIDI}\x07 $(calc) {markup} " + "A" * 300
    rows = configs(config(["client", f"remote {nasty} 1194", f"local {nasty}"], name=nasty, file=nasty),
                   config(["client"], folder="../../etc"),                       # not a folder it reads
                   config(["client"], name=""),
                   {"folder": "user", "name": "odd", "file": "odd.ovpn", "lines": "client", "blocks": 7},
                   {"folder": "user", "name": 7, "lines": ["client"]},
                   "not a row", None)
    assert [r["name"][:4] for r in rows] == ["evil", "odd"]
    for row in rows:
        assert core.VPN_ID.fullmatch(row["id"]) and row["id"].startswith("openvpn:")
        assert BIDI not in json.dumps(row) and "\x07" not in json.dumps(row)
        assert len(row["name"]) <= 64 and all(len(r) <= 80 for r in row["remotes"])
    assert rows[1]["role"] == "client"            # a bare string of lines still reads as lines


def test_the_number_of_configs_and_their_lines_is_bounded():
    rows = configs(*[config(["client"] * 5000, name=f"c{n}") for n in range(500)])
    assert len(rows) == vpn.MAX_CONFIGS
    # two files with the same place in the same folder are one config
    assert len(configs(config(["client"]), config(["mode server"]))) == 1


def test_no_snapshot_no_configs():
    assert vpn.openvpn_configs(None) == [] and vpn.openvpn_configs({}) == []
    assert vpn.wireguard_tunnels([]) == [] and vpn.wireguard_tunnels({}) == []


# -------------------------------------------------------------- WireGuard
def test_every_tunnel_service_is_a_tunnel_whether_up_or_not():
    rows = vpn.wireguard_tunnels(wg([tunnel("home", "Running", "Automatic"), tunnel("office", "Stopped", "Manual"),
                                     tunnel("", "Running"), {"name": 7}]))
    assert [(t["name"], t["running"], t["autostart"]) for t in rows] == [
        ("home", True, True), ("office", False, False)]
    assert rows[0]["id"] == vpn.instance_id("wireguard", "home")


def test_wg_show_gives_the_port_and_the_peers():
    rows = vpn.wireguard_tunnels(wg(
        [tunnel("home")],
        listen_port=[["home", "51820"]],
        endpoints=[["home", KEY_A, "203.0.113.20:51820"], ["home", KEY_B, "(none)"]],
        allowed_ips=[["home", KEY_A, "0.0.0.0/0 ::/0"], ["home", KEY_B, "10.66.0.7/32 not-a-net 10.66.0.7/32"]],
        latest_handshakes=[["home", KEY_A, "1797000000"], ["home", KEY_B, "0"]],
        persistent_keepalive=[["home", KEY_A, "25"], ["home", KEY_B, "off"]],
    ))
    home = one(rows)
    assert home["listenPort"] == 51820 and home["peerCount"] == 2
    a, b = home["peers"]
    assert a == {"key": KEY_A[:8], "endpoint": "203.0.113.20:51820", "allowedIps": ["0.0.0.0/0", "::/0"],
                 "anyAddress": True, "lastHandshake": 1797000000, "keepalive": 25}
    assert b == {"key": KEY_B[:8], "endpoint": None, "allowedIps": ["10.66.0.7/32"],
                 "anyAddress": False, "lastHandshake": None, "keepalive": None}


def test_a_tunnel_only_wg_show_knows_is_still_listed_and_names_match_whatever_the_case():
    rows = vpn.wireguard_tunnels(wg([tunnel("Home", "Stopped")], listen_port=[["home", "51820"], ["lab", "51821"]]))
    assert [(t["name"], t["running"], t["listenPort"]) for t in rows] == [("Home", True, 51820), ("lab", True, 51821)]


def test_wg_show_lines_that_are_not_what_wg_prints_are_ignored():
    rows = vpn.wireguard_tunnels(wg(
        [tunnel("home")],
        listen_port=[["home"], ["home", "port"], "home\t51820", 7],
        endpoints=[["home", "not-a-key", "203.0.113.20:1"], ["home", KEY_A], ["", KEY_A, "x"], [7, KEY_A, "x"]],
        allowed_ips="home x y",
    ))
    assert one(rows)["listenPort"] is None and one(rows)["peers"] == []
    odd = {"wireguardTunnels": [tunnel("home")], "wgShow": ["not", "a", "dict"]}
    assert vpn.wireguard_tunnels(odd)[0]["peers"] == []


def test_peers_past_the_limit_are_counted_once_each_not_listed():
    keys = [(f"Peer{n:04d}" + "C" * 40)[:43] + "=" for n in range(vpn.MAX_PEERS + 10)]
    snap = wg([tunnel("hub")], endpoints=[["hub", k, "(none)"] for k in keys],
              allowed_ips=[["hub", k, "10.0.0.1/32"] for k in keys],
              latest_handshakes=[["hub", k, "0"] for k in keys])
    hub = one(vpn.wireguard_tunnels(snap))
    assert len(hub["peers"]) == vpn.MAX_PEERS and hub["peerCount"] == vpn.MAX_PEERS + 10


# ------------------------------------------------------- rows on the card
def test_a_stopped_tunnel_is_an_idle_row_and_a_running_one_shares_its_adapter_row():
    snap = wg([tunnel("home", "Running", "Automatic"), tunnel("office", "Stopped")],
              listen_port=[["home", "51820"]])
    snap["netAdapters"] = [{"name": "home", "description": "WireGuard Tunnel", "status": "Up", "ifIndex": 40,
                            "ips": ["10.66.0.2"], "defaultRoute": False}]
    rows = {r["name"]: r for r in vpn.detect(core.normalise_snapshot(snap))}
    assert rows["home"]["status"] == "connected" and rows["home"]["sources"] == ["adapter", "service"]
    assert rows["home"]["details"]["kind"] == "wireguard" and rows["home"]["details"]["listenPort"] == 51820
    assert rows["office"]["status"] == "idle" and rows["office"]["sources"] == ["service"]
    assert rows["office"]["id"] == vpn.instance_id("wireguard", "office")


def test_a_tunnel_named_after_a_brand_belongs_to_that_brand():
    rows = vpn.detect(wg([tunnel("ProtonVPN", "Stopped")]))
    assert [(r["productId"], r["id"]) for r in rows] == [("protonvpn", "protonvpn")]


def test_an_openvpn_server_is_a_row_of_its_own_and_clients_sit_on_the_openvpn_row():
    snap = core.normalise_snapshot({
        "ok": True,
        "openvpnConfigs": [config(["mode server"], name="home-server", folder="auto"),
                           config(["client", "remote vpn.example.net 1194"], name="travel")],
        "openvpnProcesses": [process("C:\\Program Files\\OpenVPN\\config-auto\\home-server.ovpn")],
        "runningServices": [{"name": "OpenVPNService", "displayName": "OpenVPNService"}],
    })
    rows = {r["id"]: r for r in vpn.detect(snap)}
    server = rows[vpn.instance_id("openvpn", "auto/home-server.ovpn")]
    assert server["role"] == "server" and server["status"] == "connected" and server["sources"] == ["config"]
    assert server["details"]["kind"] == "openvpn-server" and server["name"] == "home-server"
    product = rows["openvpn"]
    assert product["role"] is None and product["sources"] == ["service", "config"]
    assert [c["name"] for c in product["details"]["configs"]] == ["travel"]


def test_a_config_that_cannot_be_checked_gets_a_row_of_its_own():
    snap = core.normalise_snapshot({
        "ok": True,
        "openvpnConfigs": [config([], name="locked", folder="auto", unreadable=True),
                           config(["client", "remote a.example"], name="travel")],
        "runningServices": [{"name": "OpenVPNService", "displayName": "OpenVPNService"}],
    })
    rows = {r["id"]: r for r in vpn.detect(snap)}
    locked = rows[vpn.instance_id("openvpn", "auto/locked.ovpn")]
    assert locked["role"] == "unknown" and locked["details"]["kind"] == "openvpn-unread"
    assert locked["details"]["reason"] == "unreadable" and locked["sources"] == ["config"]
    # the service belongs to the product's row, not to a config that may be a server
    assert rows["openvpn"]["sources"] == ["service", "config"]


# ---------------------------------------------------------- the firewall
def fw_snap(**rules):
    snap = {"firewall": [{"profile": p, "enabled": True, "effectiveInbound": "BlockInbound"}
                         for p in ("Domain", "Private", "Public")],
            "firewallRulesScanned": True}
    snap.update(rules)
    return snap


def rule(port, profiles=("Private",), name="rule"):
    return {"port": port, "lo": port, "hi": port, "profiles": list(profiles), "rule": name, "program": "",
            "owned": False, "remoteAddresses": ["Any"]}


def test_a_tcp_rule_does_not_open_the_same_udp_port_and_the_other_way_round():
    every = {"Domain", "Private", "Public"}
    tcp_only = fw_snap(firewallAllowPorts=[rule(1194, name="tcp 1194")])
    assert threat.port_reachable(1194, every, tcp_only, proto="tcp")[0] == "open"
    assert threat.port_reachable(1194, every, tcp_only, proto="udp")[0] == "blocked"
    udp_only = fw_snap(firewallUdpAllowPorts=[rule(1194, name="udp 1194")])
    status, why = threat.port_reachable(1194, every, udp_only, proto="udp")
    assert status == "open" and '"udp 1194"' in why
    assert threat.port_reachable(1194, every, udp_only)[0] == "blocked"           # TCP is the default
    assert threat.port_reachable(1194, every, udp_only, proto="sctp")[0] == "unknown"


def test_a_udp_rule_for_one_program_is_matched_to_that_program():
    snap = fw_snap(firewallUdpAllowPrograms=[{"program": OPENVPN_EXE, "profiles": ["Public"], "rule": "OpenVPN",
                                              "remoteAddresses": ["Any"]}])
    every = {"Domain", "Private", "Public"}
    assert threat.port_reachable(1194, every, snap, {"path": OPENVPN_EXE}, "udp")[0] == "open"
    assert threat.port_reachable(1194, every, snap, {"path": "C:\\Other\\x.exe"}, "udp")[0] == "blocked"
    assert threat.port_reachable(1194, every, snap, {"path": ""}, "udp")[0] == "unknown"   # owner not known


# ---------------------------------------------------------------- findings
def server_snap(lines=("mode server", "tls-server"), running=True, folder="user", auto=False, blocks=("ca",),
                **extra):
    snap = fw_snap(openvpnConfigs=[config(list(lines), name="home-server", folder=folder, blocks=blocks)],
                   openvpnProcesses=[process("home-server.ovpn")] if running else [],
                   openvpnAutoStart=auto, **extra)
    snap["ok"] = True
    return core.normalise_snapshot(snap)


def of(events, kind):
    return [e for e in events if e["kind"] == kind]


def test_a_running_server_is_a_warning_that_says_who_can_reach_it(analyse):
    events = analyse(server_snap(firewallUdpAllowPorts=[rule(1194)]))
    event = one(of(events, "vpn-server"))
    assert event["severity"] == "warning" and event["title"] == "This PC is running an OpenVPN server"
    detail = event["detail"]
    assert '"home-server" waits for other machines to connect in on UDP port 1194.' in detail
    assert 'The firewall lets that port in (Private: allowed by "rule").' in detail
    assert "Anyone who reaches the port gets an answer" in detail and "Clients need a certificate." in detail
    assert event["meta"]["firewall"] == "open" and event["meta"]["running"] is True
    assert event["key"] == f"vpn-server:{event['meta']['vpn']}:running"
    assert not of(events, "other-vpn")                                   # the server is not "another VPN" twice


def test_a_server_behind_a_closed_firewall_and_a_shared_key_says_so(analyse):
    event = one(of(analyse(server_snap(blocks=("ca", "tls-crypt"))), "vpn-server"))
    assert "The firewall blocks that port at the moment" in event["detail"]
    assert "Machines without its shared key get no answer." in event["detail"]


@pytest.mark.parametrize("running, folder, auto, severity, title", [
    (False, "user", False, "info", "An OpenVPN server is set up on this PC"),
    (False, "auto", True, "warning", "This PC starts an OpenVPN server when Windows starts"),
    (False, "auto", False, "info", "An OpenVPN server is set up on this PC"),
])
def test_a_server_that_is_not_running_is_graded_by_whether_it_starts_by_itself(
        analyse, running, folder, auto, severity, title):
    event = one(of(analyse(server_snap(running=running, folder=folder, auto=auto)), "vpn-server"))
    assert (event["severity"], event["title"]) == (severity, title)
    assert "It is not running now." in event["detail"]
    assert ("before anyone signs in" in event["detail"]) is auto


def test_marking_a_server_expected_silences_it_but_never_its_dangerous_settings(analyse):
    snap = server_snap(lines=("mode server", "tls-server", "verify-client-cert none", "management 0.0.0.0 7505"))
    server_id = vpn.openvpn_configs(snap)[0]["id"]
    before = analyse(snap)
    assert of(before, "vpn-server") and len(of(before, "vpn-config")) == 2
    core.save_allowlist({"vpns": [server_id]})
    after = analyse(snap)
    assert not of(after, "vpn-server")
    assert {e["meta"]["problem"] for e in of(after, "vpn-config")} == {"management-exposed", "no-client-auth"}


def test_a_control_port_on_the_network_is_critical_while_it_runs(analyse):
    events = analyse(server_snap(lines=("client", "remote vpn.example.net 1194", "management 0.0.0.0 7505"),
                                 firewallAllowPorts=[rule(7505, ("Public",), "mgmt")]))
    event = one(of(events, "vpn-config"))
    assert event["severity"] == "critical" and event["title"] == "OpenVPN's control port is open to the network"
    assert "on 0.0.0.0 port 7505" in event["detail"] and "it asks for no password" in event["detail"]
    assert 'The firewall lets it in (Public: allowed by "mgmt").' in event["detail"]
    assert event["meta"]["problem"] == "management-exposed" and event["meta"]["firewall"] == "open"
    idle = one(of(analyse(server_snap(lines=("client", "management 0.0.0.0 7505 pw.txt"), running=False)),
                  "vpn-config"))
    assert idle["severity"] == "warning" and " when it runs" in idle["detail"]
    assert "no password" not in idle["detail"]
    assert not of(analyse(server_snap(lines=("client", "management 127.0.0.1 7505"))), "vpn-config")


def test_a_server_that_checks_nobody_is_critical_while_it_runs(analyse):
    event = one(of(analyse(server_snap(lines=("mode server", "verify-client-cert none"))), "vpn-config"))
    assert event["severity"] == "critical" and event["title"] == "An OpenVPN server on this PC lets anyone connect"
    assert "without asking for a certificate, a password or a shared key" in event["detail"]
    with_password = server_snap(lines=("mode server", "verify-client-cert none", "auth-user-pass-verify"))
    assert not of(analyse(with_password), "vpn-config")
    assert "Clients need only a password" in one(of(analyse(with_password), "vpn-server"))["detail"]


def test_a_client_config_raises_no_server_finding_but_says_when_it_starts_by_itself(analyse):
    snap = server_snap(lines=("client", "remote vpn.example.net 1194"), running=False, folder="auto", auto=True)
    events = analyse(snap)
    assert not of(events, "vpn-server") and not of(events, "vpn-config")
    note = one(of(events, "other-vpn"))
    assert note["severity"] == "info" and '"home-server" connects when Windows starts' in note["detail"]


def test_wireguard_notes_say_who_can_come_in_and_when_it_starts(analyse):
    snap = wg([tunnel("home", "Running", "Automatic")], listen_port=[["home", "51820"]],
              endpoints=[["home", KEY_A, "203.0.113.20:51820"], ["home", KEY_B, "(none)"]],
              allowed_ips=[["home", KEY_A, "10.66.0.1/32"], ["home", KEY_B, "10.66.0.7/32"]])
    snap.update(fw_snap())
    detail = one(of(analyse(core.normalise_snapshot(snap)), "other-vpn"))["detail"]
    assert "It accepts 2 peers on UDP port 51820: only those peers can connect in through it" in detail
    assert "It starts when Windows starts, before anyone signs in." in detail
    assert "send from any address" not in detail
    snap["wgShow"]["allowed-ips"] = [["home", KEY_A, "0.0.0.0/0"]]
    snap["wgShow"]["endpoints"] = [["home", KEY_A, "203.0.113.20:51820"]]
    detail = one(of(analyse(core.normalise_snapshot(snap)), "other-vpn"))["detail"]
    assert "only that peer can connect in" in detail and "can pass on traffic from anywhere" in detail


@pytest.mark.parametrize("row, procs, auto, severity, title, words", [
    (config([], name="srv", folder="auto", unreadable=True), [], True, "warning",
     "An OpenVPN config that starts with Windows could not be checked", "could not be opened"),
    (config([], name="srv", too_big=True), [], False, "info",
     "An OpenVPN config on this PC could not be checked", "over 256 KB"),
    (config(["mode server", "config more.ovpn"], name="srv"), [process("srv.ovpn")], False, "warning",
     "A running OpenVPN tunnel could not be checked", "pulls in another file"),
])
def test_a_config_that_cannot_be_checked_is_reported_by_how_it_runs(analyse, row, procs, auto, severity,
                                                                     title, words):
    snap = fw_snap(openvpnConfigs=[row], openvpnProcesses=procs, openvpnAutoStart=auto)
    snap["ok"] = True
    event = one(of(analyse(core.normalise_snapshot(snap)), "vpn-unread"))
    assert (event["severity"], event["title"]) == (severity, title)
    assert words in event["detail"] and "whether it waits for others to connect in is not known" in event["detail"]
    assert not of(analyse(core.normalise_snapshot(snap)), "vpn-server")
    assert ("before anyone signs in" in event["detail"]) is auto


def test_a_running_openvpn_from_elsewhere_says_where_it_waits_and_can_be_marked_expected(analyse):
    snap = fw_snap(openvpnProcesses=[process("D:\\vpn\\hidden.ovpn")],
                   udp=[{"local": "0.0.0.0", "lport": 1194, "pid": 4410}])
    snap["ok"] = True
    snap = core.normalise_snapshot(snap)
    event = one(of(analyse(snap), "vpn-unread"))
    assert event["severity"] == "warning"
    assert 'Its config "hidden.ovpn" is not in any of OpenVPN\'s config folders' in event["detail"]
    assert "It is waiting for packets on 0.0.0.0:1194/udp." in event["detail"]
    assert event["key"] == f"vpn-unread:{event['meta']['vpn']}:running:elsewhere"
    core.save_allowlist({"vpns": [event["meta"]["vpn"]]})
    assert not of(analyse(snap), "vpn-unread")
    # started with no config file at all, and listening on nothing
    bare = fw_snap(openvpnProcesses=[{"pid": 9, "path": OPENVPN_EXE, "commandLine": "openvpn --dev tun"}])
    bare["ok"] = True
    detail = one(of(analyse(core.normalise_snapshot(bare)), "vpn-unread"))["detail"]
    assert detail.startswith("It was started without a config file")
    assert "It is not waiting for packets on any port this PC can see." in detail


def test_a_server_whose_clients_a_plugin_or_the_control_port_checks_says_so(analyse):
    plugin = server_snap(lines=("mode server", "verify-client-cert none", "plugin"))
    events = analyse(plugin)
    assert not of(events, "vpn-config")
    assert "A plugin decides who may connect" in one(of(events, "vpn-server"))["detail"]
    port = server_snap(lines=("mode server", "verify-client-cert none", "management-client-auth"))
    assert "control port decides who may connect" in one(of(analyse(port), "vpn-server"))["detail"]


# ------------------------------------------------------------- the advisor
FORBIDDEN = ["home-server", "travel", "vpn.example.net", "203.0.113.20", KEY_A[:8], "wg-home", "7505x"]


def test_tunnel_names_servers_keys_and_endpoints_never_reach_the_advisor(analyse):
    snap = server_snap(lines=("mode server", "tls-server", "verify-client-cert none", "management 0.0.0.0 7505",
                              "client-to-client"), folder="auto", auto=True)
    snap["openvpnConfigs"].append(config(["client", "remote vpn.example.net 1194", "local 203.0.113.20"],
                                         name="travel"))
    snap.update(wg([tunnel("wg-home", "Running", "Automatic")], listen_port=[["wg-home", "51820"]],
                   endpoints=[["wg-home", KEY_A, "203.0.113.20:51820"]],
                   allowed_ips=[["wg-home", KEY_A, "0.0.0.0/0"]]))
    snap = core.normalise_snapshot(snap)
    events = analyse(snap)
    state = {"events": events, "vpns": vpn.with_expected(vpn.detect(snap), core.load_allowlist()),
             "zt": {"ok": True, "networks": []}, "allowlist": core.load_allowlist()}
    assert "vpn.example.net" in json.dumps(state) and KEY_A[:8] in json.dumps(state)   # the dashboard has them
    digest, red = redact.build_digest(state, [])
    text = json.dumps(digest)
    for needle in FORBIDDEN:
        assert needle not in text, f"{needle!r} leaked into the prompt"
    assert red.leaks(text) == []
    # and the last check would refuse them had they slipped through
    assert red.leaks("vpn.example.net and 203.0.113.20") == ["203.0.113.20", "vpn.example.net"]
    assert red.leaks("listening on 0.0.0.0 and 127.0.0.1") == []
    kinds = {f["kind"]: f for f in digest["current_findings"]}
    assert kinds["vpn-server"] == {
        "kind": "vpn-server", "severity": "warning", "product": "OpenVPN", "running": True,
        "starts_with_windows": True, "protocol": "udp", "port": 1194, "firewall": "blocked",
        "strangers_get_an_answer": True, "clients_checked_by": "none", "clients_reach_each_other": True}
    problems = {f["problem"] for f in digest["current_findings"] if f["kind"] == "vpn-config"}
    assert problems == {"management-exposed", "no-client-auth"}
    server = next(v for v in digest["other_vpns"] if v.get("waits_for_others_to_connect"))
    assert server["control_port_open_to_network"] is True and server["port"] == 1194
    wire = next(v for v in digest["other_vpns"] if v["product"] == "WireGuard")
    assert wire["peers"] == 1 and wire["peers_that_may_send_from_any_address"] == 1
    assert wire["listen_port"] == 51820 and wire["starts_with_windows"] is True
    product = next(v for v in digest["other_vpns"] if v["product"] == "OpenVPN" and "configs" in v)
    assert product == dict(product, configs=1, configs_running=0, configs_starting_with_windows=0)


def test_a_remote_named_like_a_word_in_the_prompt_cannot_switch_the_advisor_off(analyse):
    # whoever writes a config chooses its remotes; one called "info" or after a
    # program must not make every prompt look like a leak
    snap = server_snap(lines=("client", "remote info 1194", "remote openvpn.exe", "remote warning",
                              "remote vpn.example.net 1194"), running=False)
    events = analyse(snap)
    state = {"events": events, "vpns": vpn.with_expected(vpn.detect(snap), core.load_allowlist()),
             "zt": {"ok": True, "networks": []}, "allowlist": core.load_allowlist()}
    digest, red = redact.build_digest(state, [])
    text = json.dumps(digest)
    assert "info" in text and red.leaks(text) == []
    assert red.leaks("vpn.example.net") == ["vpn.example.net"]
    assert red.leaks("info warning openvpn.exe") == []


@pytest.mark.parametrize("text, host", [
    ("vpn.example.net", "vpn.example.net"), ("vpn.example.net:1194", "vpn.example.net"),
    ("VPN.Example.NET.", "VPN.Example.NET"), ("203.0.113.9:1", "203.0.113.9"), ("[2001:db8::5]:51820", "2001:db8::5"),
    ("info", ""), ("localhost", ""), ("openvpn.exe", ""), ("CONFIG.JSON", ""), ("a.b", ""), ("x" * 300 + ".com", ""),
    ("0.0.0.0", ""), ("[::]:1", ""), ("127.0.0.1", ""), ("", ""), (None, ""), ("1.2", ""),
])
def test_only_an_address_or_a_dotted_name_is_withheld(text, host):
    assert redact._host(text) == host


def test_a_config_that_cannot_be_checked_reaches_the_advisor_as_fixed_words(analyse):
    snap = fw_snap(openvpnConfigs=[config([], name="home-server", folder="auto", unreadable=True)],
                   openvpnProcesses=[process("C:\\Program Files\\OpenVPN\\config-auto\\home-server.ovpn")],
                   openvpnAutoStart=True, udp=[{"local": "203.0.113.20", "lport": 1194, "pid": 4410}])
    snap["ok"] = True
    snap = core.normalise_snapshot(snap)
    state = {"events": analyse(snap), "vpns": vpn.with_expected(vpn.detect(snap), core.load_allowlist()),
             "zt": {"ok": True, "networks": []}, "allowlist": core.load_allowlist()}
    digest, red = redact.build_digest(state, [])
    text = json.dumps(digest)
    assert "home-server" not in text and "203.0.113.20" not in text and red.leaks(text) == []
    finding = next(f for f in digest["current_findings"] if f["kind"] == "vpn-unread")
    assert finding == {"kind": "vpn-unread", "severity": "warning", "product": "OpenVPN", "running": True,
                       "starts_with_windows": True, "why_not_checked": "unreadable", "ports_it_waits_on": 1}
    row = next(v for v in digest["other_vpns"] if v.get("settings_could_not_be_checked"))
    assert row["why_not_checked"] == "unreadable" and row["ports_it_waits_on"] == 1
    assert redact._vpn_details({"kind": "openvpn-unread", "reason": "<b>", "listening": "x"}, red) == {
        "why_not_checked": "other", "starts_with_windows": False, "ports_it_waits_on": 0}


def test_odd_details_give_the_advisor_nothing():
    red = redact.Redactor()
    assert redact._vpn_details(None, red) == {} and redact._vpn_details({"kind": "nope"}, red) == {}
    assert redact._vpn_details({"kind": "wireguard", "peers": "x"}, red)["peers"] == 0
    assert redact._vpn_details({"kind": "openvpn", "configs": [7, None]}, red)["configs"] == 0
    assert redact._host(None) == "" and redact._host("[2001:db8::5]:51820") == "2001:db8::5"
    assert redact._host("localhost") == "" and redact._host("[::]:1") == ""


# ------------------------------------------------- the snapshot and the poller
def test_the_collector_keys_are_normalised_like_every_other_list():
    snap = core.normalise_snapshot({"ok": True, "openvpnConfigs": {"folder": "user", "name": "a", "lines": "client",
                                                                   "blocks": "key"},
                                    "wireguardTunnels": {}, "openvpnProcesses": None, "wgShow": "nope",
                                    "firewallUdpAllowPorts": {"port": 1, "profiles": "Public",
                                                              "remoteAddresses": "Any"},
                                    "firewallUdpOwnedProfiles": "Public"})
    assert snap["openvpnConfigs"][0]["lines"] == ["client"] and snap["openvpnConfigs"][0]["blocks"] == ["key"]
    assert snap["wireguardTunnels"] == [] and snap["openvpnProcesses"] == [] and snap["wgShow"] == {}
    assert snap["firewallUdpAllowPorts"][0]["profiles"] == ["Public"]
    assert snap["firewallUdpOwnedProfiles"] == ["Public"]
    # tabs do not survive the cleaning, which is why the collector sends wg's columns as parts
    assert core.normalise_snapshot({"x": "a\tb"})["x"] == "ab"


def test_the_udp_rules_are_carried_between_audits_like_the_tcp_ones():
    for key in ("firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther",
                "firewallUdpOwnedProfiles"):
        assert key in core.Poller._RULE_KEYS
    assert set(threat._UDP_RULES.values()) <= set(core.Poller._RULE_KEYS)


# ---------------------------------------------------------- the dashboard
def test_the_card_gets_the_details_and_a_server_can_be_marked_expected(sentinel, monkeypatch):
    import sentinel_app
    client, headers = sentinel
    snap = server_snap(firewallUdpAllowPorts=[rule(1194)])
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    server = next(v for v in state["vpns"] if v["role"] == "server")
    assert server["details"]["kind"] == "openvpn-server" and server["expected"] is False
    resp = client.post("/api/allowlist", json={"action": "add", "bucket": "vpns", "value": server["id"]},
                       headers=headers)
    assert resp.status_code == 200
    state = client.get("/api/state", headers=headers).get_json()
    assert next(v for v in state["vpns"] if v["role"] == "server")["expected"] is True


# ----------------------------------------------------------- the collector
def test_the_collector_never_asks_wireguard_for_its_private_keys():
    section = COLLECTOR.split("$wgShow = [ordered]@{}", 1)[1].split("# ----", 1)[0]
    assert "'listen-port', 'endpoints', 'allowed-ips', 'latest-handshakes', 'persistent-keepalive'" in section
    assert '"show all $field"' in section and "dump" not in section and "private" not in section.lower()
    # only the copy administrators control, only elevated, never one found on the PATH
    assert "GetFolderPath('ProgramFiles')) 'WireGuard\\wg.exe'" in COLLECTOR
    assert "if (-not $elevated)" in section and "Invoke-Bounded $wgExe" in section


def test_the_collector_keeps_only_named_directives_and_never_a_block():
    reader = COLLECTOR.split("function Read-OvpnText", 1)[1].split("\n}\n", 1)[0]
    for word in ("auth-user-pass'", "'askpass", "'up'", "'down'", "'script-security"):
        assert word not in reader, word
    # key material is skipped; only a <connection> is read, and only for where it connects
    assert "if ($block -cne 'connection') { continue }" in reader
    assert "-ccontains $name -and -not $block" in reader
    folder = COLLECTOR.split("function Read-OvpnFolder", 1)[1].split("\n}\n", 1)[0]
    assert folder.count("ReparsePoint") == 2 and "$extensions -notcontains $entry.Extension" in folder
    # and every file is checked for links again right before it is opened
    assert folder.index("Test-NoLinkBetween $base $entry.FullName") < folder.index("Read-OvpnFile $entry.FullName")


@windows
@pytest.mark.integration
def test_the_collectors_reader_keeps_keys_and_links_out(tmp_path):
    sys.path.insert(0, str(ROOT / "tests"))
    from test_powershell import run_helper
    out = run_helper("ovpn_configs.ps1", "-Repo", str(ROOT), "-Work", str(tmp_path))
    assert "CANARY" not in json.dumps({k: v for k, v in out.items() if k != "lockedNote"})
    rows = {r["file"]: r for r in out["rows"]}
    # no .txt, not too deep, not through the link
    assert set(rows) == {"big.ovpn", "bom.ovpn", "held.ovpn", "locked.ovpn", "long-lines.ovpn", "office.ovpn",
                         "padded.ovpn", "server.ovpn", "setenv.ovpn", "tags.ovpn", "unterminated.ovpn",
                         "sub\\nested.ovpn", "sub\\two\\deeper.ovpn"}
    office = rows["office.ovpn"]
    assert office["lines"][:5] == [["client"], ["dev", "tun"], ["proto", "udp"], ["nobind"],
                                   ["redirect-gateway", "def1"]]
    # a plugin's settings, an included file's path and a password file are never kept
    assert ["plugin"] in office["lines"] and ["config"] in office["lines"]
    assert ["port", "1195"] in office["lines"]                                # -- is dropped
    assert ["management", "127.0.0.1", "7505"] in office["lines"]             # not the comment after it
    remotes = [line for line in office["lines"] if line[0] == "remote"]
    assert remotes[0] == ["remote", "vpn.example.net", "1194"] and remotes[1] == ["remote", "x" * 96]
    assert office["blocks"] == ["ca", "key", "tls-crypt"] and office["folder"] == "user"
    server = rows["server.ovpn"]
    assert ["remote", "inside-connection.example", "443", "tcp"] in server["lines"]   # a <connection> is read
    assert ["port", "1194"] in server["lines"] and ["port", "9999"] not in server["lines"]   # for where only
    assert ["auth-user-pass-verify"] in server["lines"] and server["blocks"] == ["connection", "dh"]
    assert rows["unterminated.ovpn"]["lines"] == [["client"]]                 # nothing after an open block
    assert rows["big.ovpn"]["tooBig"] is True and rows["big.ovpn"]["lines"] == []
    # the corners where OpenVPN reads differently from a plain reading
    assert rows["tags.ovpn"]["lines"] == [["client"], ["remote", "after-tags.example", "1"]]
    assert rows["tags.ovpn"]["blocks"] == ["key", "cert", "tls-auth", "ca"]
    assert ["mode", "server"] in rows["long-lines.ovpn"]["lines"] and ["tls-server"] in rows["long-lines.ovpn"]["lines"]
    assert ["mode", "server"] in rows["setenv.ovpn"]["lines"]
    assert rows["padded.ovpn"]["lines"] == [["client"], ["port", "300"], ["lport", "1194"], ["nobind"],
                                            ["mode", "server"], ["remote", "padded.example", "1"]]
    assert rows["bom.ovpn"]["lines"] == [["mode", "server"], ["tls-server"]]
    # a file another program has open for writing is still read; one it locks is listed as unreadable
    assert rows["held.ovpn"]["lines"] == [["mode", "server"], ["port", "443"]]
    assert rows["locked.ovpn"]["unreadable"] is True and "locked.ovpn" in out["lockedNote"]
    assert out["capped"] == 64 and "more than 64" in out["errors"]["openvpnConfigs"]
    assert out["withExtension"] == ["other.conf", "plain.ovpn"] and out["withoutExtension"] == ["plain.ovpn"]
    assert out["split"] == {"plain": ["remote", "vpn.example.net", "1194", "udp"],
                            "quoted": ["remote", 'a b"c', "d\\e", "f g"],
                            "comment": ["management", "127.0.0.1", "7505"],
                            "hashInWord": ["remote", "a#b", "1"], "unclosed": None, "empty": []}
    # and what the reader kept reads as intended
    parsed = {c["file"]: c for c in vpn.openvpn_configs(core.normalise_snapshot(
        {"ok": True, "openvpnConfigs": out["rows"]}))}
    assert parsed["server.ovpn"]["role"] == "server" and parsed["server.ovpn"]["clientAuth"] == "password"
    assert parsed["server.ovpn"]["management"]["network"] is True
    assert parsed["office.ovpn"]["role"] == "unknown" and parsed["office.ovpn"]["reason"] == "includes"
    assert parsed["office.ovpn"]["strangersAnswered"] is False and parsed["office.ovpn"]["port"] == 1195
    assert parsed["office.ovpn"]["management"]["password"] is False
    for name in ("long-lines.ovpn", "setenv.ovpn", "padded.ovpn", "bom.ovpn", "held.ovpn"):
        assert parsed[name]["role"] == "server", name
    assert parsed["padded.ovpn"]["port"] == 1194 and parsed["held.ovpn"]["port"] == 443
    assert parsed["tags.ovpn"]["role"] == "client" and parsed["tags.ovpn"]["strangersAnswered"] is False
    assert parsed["locked.ovpn"]["role"] == "unknown" and parsed["locked.ovpn"]["reason"] == "unreadable"
    assert parsed["big.ovpn"]["reason"] == "too big"


@windows
@pytest.mark.integration
def test_the_real_collector_reports_the_tunnel_keys_in_their_shapes():
    snap = core.run_collector(lookback_minutes=5, max_events=5)
    assert snap["ok"] is True
    for key in ("openvpnConfigs", "openvpnProcesses", "wireguardTunnels", "firewallUdpAllowPorts",
                "firewallUdpAllowPrograms", "firewallUdpAllowOther", "firewallUdpOwnedProfiles"):
        assert isinstance(snap[key], list), key
    assert isinstance(snap["openvpnAutoStart"], bool) and isinstance(snap["wgShow"], dict)
    for row in snap["openvpnConfigs"]:
        assert row["folder"] in ("auto", "system", "user", "connect") and isinstance(row["lines"], list)
    for row in snap["wireguardTunnels"]:
        assert set(row) == {"name", "status", "startType"}
    # whatever this machine has, reading it does not fail and gives rows of the promised shape
    for cfg in vpn.openvpn_configs(snap):
        assert cfg["role"] in ("server", "client", "unknown")
    assert all(isinstance(t["peers"], list) for t in vpn.wireguard_tunnels(snap))


# ------------------------------------------------------------- odd corners
def test_process_rows_that_are_not_rows_are_ignored():
    procs = [{"pid": "4410", "commandLine": "openvpn --config office.ovpn"},     # pid is not a number
             {"pid": True, "commandLine": "openvpn --config office.ovpn"},
             {"pid": 4411, "commandLine": None},
             {"pid": 4413, "commandLine": "openvpn --config office.ovpn --management --daemon"}]
    cfg = one(configs(config(["client", "remote"]), procs=procs,
                      udp=[{"local": "0.0.0.0", "lport": 1194, "pid": 4413},
                           {"local": "0.0.0.0", "lport": 1194, "pid": 4413},
                           {"local": "0.0.0.0", "lport": "x", "pid": 4413}]))
    assert cfg["running"] is True and cfg["listening"] == ["0.0.0.0:1194/udp"]   # once, and only real ports
    assert cfg["management"] is None                     # "--management" with no arguments sets nothing
    assert cfg["remotes"] == []                          # a remote line with no host


def test_a_running_openvpn_whose_config_was_not_read_is_reported_as_unknown():
    elsewhere = "C:\\Users\\someone\\Desktop\\secret-tunnel.ovpn"
    rows = configs(config(["client", "remote a.example"]),
                   procs=[process("office.ovpn"),
                          process(elsewhere, pid=4420, extra="--management 0.0.0.0 7505"),
                          {"pid": 4430, "path": OPENVPN_EXE, "commandLine": "openvpn --dev tun --mode server"}],
                   udp=[{"local": "0.0.0.0", "lport": 1194, "pid": 4420}])
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"office", "secret-tunnel", "command line"}
    assert by_name["office"]["running"] is True and by_name["office"]["role"] == "client"
    away = by_name["secret-tunnel"]
    assert away["role"] == "unknown" and away["reason"] == "elsewhere" and away["folder"] == "process"
    assert away["running"] is True and away["listening"] == ["0.0.0.0:1194/udp"]
    assert away["management"]["network"] is True and away["file"] == "secret-tunnel.ovpn"
    # the path can hold the account's name: the id shows only the file's
    assert "someone" not in away["id"] and core.VPN_ID.fullmatch(away["id"])
    bare = by_name["command line"]
    assert bare["role"] == "unknown" and bare["file"] == "" and core.VPN_ID.fullmatch(bare["id"])
    # two different paths with the same file name stay two rows
    twins = configs(procs=[process("C:\\a\\x.ovpn", pid=1), process("C:\\b\\x.ovpn", pid=2)])
    assert len({r["id"] for r in twins}) == 2


def test_a_blank_line_and_every_server_sentence_have_their_place(analyse):
    cfg = one(configs(config(["   ", "mode server", "duplicate-cn", "management 0.0.0.0"])))
    assert cfg["duplicateCn"] is True and cfg["management"]["port"] is None
    events = analyse(server_snap(lines=("mode server", "tls-server", "duplicate-cn", "management 0.0.0.0")))
    assert "Several clients may share one certificate." in one(of(events, "vpn-server"))["detail"]
    mgmt = one(of(events, "vpn-config"))
    assert "on 0.0.0.0." in mgmt["detail"] and "The firewall" not in mgmt["detail"]


def test_a_tunnel_with_no_peers_or_not_running_adds_nothing_about_peers():
    assert threat.Detector._wireguard_words({"running": True, "peerCount": 0}) == ""
    assert threat.Detector._wireguard_words({"running": False, "peerCount": 3}) == ""
    assert "before anyone signs in" in threat.Detector._wireguard_words({"autostart": True})
