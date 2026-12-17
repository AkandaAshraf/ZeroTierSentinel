"""Demo server: both dashboards, showing invented data.

For screenshots and for clicking through the pages by hand. It reads nothing
from this PC and cannot change it:

* the collector is replaced by `build_snapshot`, so PowerShell never starts;
* blocking, unblocking and listing firewall rules happen in memory, and
  so do the Firewall card's rules and its switch;
* notifications are printed here instead of being raised;
* as a backstop, this process refuses to start any child process at all;
* state (access key, trusted list, alert history) goes to a temporary folder
  that is deleted on exit, so real state is never read or written.

Everything else is the real program: the same pages, rules, access key,
cookies and security headers, served on 127.0.0.1 only.

Run:  .venv\\Scripts\\python.exe tests\\demo.py [--port 5155] [--sessions-port 5156]

This is a development tool. setup.ps1 does not install the tests folder.

Every address below comes from a range reserved for documentation or is a
made-up private one; the host, accounts and ZeroTier ids are invented.
"""
from __future__ import annotations

import argparse
import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HOST = "DESKTOP-DEMO"
USER = f"{HOST}\\alex"

# The mesh. A ZeroTier network id starts with its controller's node id.
NWID = "a1b2c3d4e5f60718"
CONTROLLER = NWID[:10]
NODE = "9e8d7c6b5a"
ZT_NET = "10.147.20.0/24"
ZT_IP = "10.147.20.10"
PEER_RDP = "10.147.20.87"      # the peer that is reaching in
PEER_WEB = "10.147.20.31"
PEER_IDLE = "10.147.20.52"

LAN_IP = "192.168.77.25"
LAN_PEER = "192.168.77.40"
WG_IP = "10.66.0.2"
WG_PEER = "203.0.113.20"       # the WireGuard server this PC connects to
# An invented WireGuard public key, in the shape of a real one.
WG_KEY = ("DemoPeerKeyNotARealOne" + "A" * 32)[:43] + "="
OPENVPN = "C:\\Program Files\\OpenVPN"
KNOCKER = "203.0.113.45"       # the source of the failed sign-ins

# Every address in the snapshot must fall inside one of these (the tests check).
ALLOWED_NETS = ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24",
                ZT_NET, "192.168.77.0/24", "10.66.0.0/24")


# Where the invented listeners' programs live; the firewall verdict compares
# these with the programs that allow rules name.
_PATHS = {"svchost": "C:\\Windows\\System32\\svchost.exe", "System": "System",
          "python": "C:\\Program Files\\Python313\\python.exe"}


def _listen(port: int, pid: int, proc: str, local: str = "0.0.0.0") -> dict:
    return {"local": local, "lport": port, "remote": "0.0.0.0", "rport": 0,
            "state": "Listen", "pid": pid, "proc": proc, "onZt": False, "ztNwid": None,
            "path": _PATHS.get(proc)}


def _conn(local: str, lport: int, remote: str, rport: int, pid: int, proc: str) -> dict:
    on_zt = ZT_IP in (local, remote)
    return {"local": local, "lport": lport, "remote": remote, "rport": rport,
            "state": "Established", "pid": pid, "proc": proc,
            "onZt": on_zt, "ztNwid": NWID if on_zt else None}


def build_snapshot(now: datetime | None = None, started: datetime | None = None,
                   include_firewall_rules: bool = True) -> dict:
    """One collector pass, as ztmon/collect.ps1 would emit it, all invented.

    `started` anchors the times of the events in it, so they stay put while
    the demo runs; `now` is the time of this pass.
    """
    now = now or datetime.now().astimezone()
    started = started or now

    def ago(minutes: float) -> str:
        return (started - timedelta(minutes=minutes)).isoformat()

    tcp = [
        _listen(135, 1100, "svchost"),
        _listen(445, 4, "System"),
        _listen(3389, 1432, "svchost"),
        _listen(8080, 9120, "python"),
        _listen(5055, 7300, "python", local="127.0.0.1"),
        # inbound over ZeroTier: a peer on Remote Desktop, another on a dev server
        _conn(ZT_IP, 3389, PEER_RDP, 51544, 1432, "svchost"),
        _conn(ZT_IP, 8080, PEER_WEB, 60212, 9120, "python"),
        # outbound over ZeroTier: a session this PC opened, never an alert
        _conn(ZT_IP, 52110, PEER_WEB, 22, 8844, "ssh"),
        # the file-share client on the home network
        _conn(LAN_IP, 445, LAN_PEER, 49870, 4, "System"),
        # ordinary outbound traffic
        _conn(LAN_IP, 52301, "198.51.100.14", 443, 6512, "msedge"),
        _conn(LAN_IP, 52302, "198.51.100.14", 443, 6512, "msedge"),
        _conn(LAN_IP, 52307, "198.51.100.80", 443, 6512, "msedge"),
        _conn(LAN_IP, 52340, "192.0.2.25", 443, 3980, "svchost"),
        _conn("127.0.0.1", 52400, "127.0.0.1", 5055, 6512, "msedge"),
    ]

    failed = [
        {"id": 88410 - i, "time": ago(3 + i * 0.4), "user": user, "srcIp": KNOCKER,
         "workstation": "-", "logonType": "3", "localCaller": False, "process": ""}
        for i, user in enumerate(["Administrator", "admin", "Administrator", "alex",
                                  "admin", "backup", "Administrator", "alex"])
    ]
    # one mistyped password at the keyboard, for contrast
    failed.append({"id": 87120, "time": ago(95), "user": "alex", "srcIp": "-",
                   "workstation": "-", "logonType": "2", "localCaller": True,
                   "process": "winlogon.exe", "callerOutsideWindows": False,
                   "logonProcess": "User32"})
    # what a new browser profile leaves behind: a check, not a person
    failed.append({"id": 87005, "time": ago(140), "user": "-", "srcIp": "-",
                   "workstation": "-", "logonType": "2", "localCaller": True,
                   "process": "msedge.exe", "callerOutsideWindows": True,
                   "logonProcess": "Advapi"})

    firewall_ports: list[dict] = []
    firewall_wide: list[dict] = []
    if include_firewall_rules:
        firewall_ports = [
            {"port": 3389, "lo": 3389, "hi": 3389, "profiles": ["Any"],
             "rule": "Remote Desktop - User Mode (TCP-In)", "program": _PATHS["svchost"],
             "owned": False, "remoteAddresses": ["Any"]},
        ]
        firewall_wide = [
            {"rule": "Demo Media Server", "name": "{5D0C7A11-0000-4000-8000-00000000DEM0}",
             "profiles": ["Private", "Public"], "protocol": "Any", "owner": "", "package": "",
             "remoteAddresses": ["Any"]},
            {"rule": "Allow ping (ICMPv4-In)", "name": "DemoAllowPing4",
             "profiles": ["Public"], "protocol": "ICMPv4", "owner": "", "package": "",
             "remoteAddresses": ["Any"]},
        ]

    return {
        "ok": True,
        "ts": now.isoformat(),
        "host": HOST,
        "elevated": True,
        "currentUser": USER,
        "consoleUser": USER,
        "errors": {},
        "localIps": [LAN_IP, ZT_IP, WG_IP, "127.0.0.1", "::1"],
        "zt": {
            "ok": True, "address": NODE, "version": "1.14.2", "online": True,
            "networks": [{
                "nwid": NWID, "name": "home-mesh", "status": "OK", "type": "PRIVATE",
                "assignedAddresses": [f"{ZT_IP}/24"], "routes": [ZT_NET],
                "allowDefault": False, "allowGlobal": False, "bridge": False,
            }],
            "peers": [
                {"address": "3f9a1c2b4d", "role": "LEAF", "version": "1.14.2", "latency": 12,
                 "pathActive": True, "pathAddress": "203.0.113.20/9993"},
                {"address": "7c0de5a1b2", "role": "LEAF", "version": "1.14.0", "latency": 38,
                 "pathActive": True, "pathAddress": "198.51.100.61/21044"},
                {"address": "b4d1e2f3a5", "role": "LEAF", "version": "1.12.2", "latency": -1,
                 "pathActive": False, "pathAddress": None},
                {"address": CONTROLLER, "role": "LEAF", "version": "1.14.2", "latency": 71,
                 "pathActive": True, "pathAddress": "192.0.2.10/9993"},
                {"address": "0f1e2d3c4b", "role": "PLANET", "version": "-1.-1.-1", "latency": 64,
                 "pathActive": True, "pathAddress": "192.0.2.77/9993"},
            ],
            "peerCount": 4, "directPeers": 3,
        },
        "ztInterfaces": [{
            "name": f"ZeroTier One [{NWID}]", "ifIndex": 23, "nwid": NWID,
            "ips": [ZT_IP], "nets": [f"{ZT_IP}/24"], "profile": "Public", "status": "Up",
        }],
        "ztNeighbors": [],
        "tcp": tcp,
        "tcpTotal": len(tcp),
        "tcpFlood": False,
        "tcpRemoteCounts": [],
        "udp": [
            {"local": "0.0.0.0", "lport": 9993, "pid": 3120, "proc": "zerotier-one_x64"},
            {"local": "0.0.0.0", "lport": 5353, "pid": 2210, "proc": "svchost"},
            {"local": LAN_IP, "lport": 137, "pid": 4, "proc": "System"},
            {"local": "0.0.0.0", "lport": 1194, "pid": 4410, "proc": "openvpn"},
            {"local": "0.0.0.0", "lport": 51820, "pid": 4460, "proc": "wireguard"},
        ],
        "failedLogons": failed,
        "netLogons": [
            {"id": 88390, "time": ago(12), "user": "alex", "srcIp": PEER_RDP,
             "workstation": "LAPTOP-DEMO", "logonType": "10", "remoteCaller": False,
             "process": "svchost.exe", "logonProcess": "User32"},
        ],
        "logonEventsCapped": {"failed": False, "succeeded": False, "cap": 400},
        "rdpEvents": [
            {"time": ago(12), "kind": "logon",
             "msg": ("Remote Desktop Services: Session logon succeeded: "
                     f"User: {USER} Session ID: 3 Source Network Address: {PEER_RDP}")},
            {"time": ago(11.9), "kind": "shell-start",
             "msg": ("Remote Desktop Services: Shell start notification received: "
                     f"User: {USER} Session ID: 3 Source Network Address: {PEER_RDP}")},
            {"time": ago(190), "kind": "disconnect",
             "msg": ("Remote Desktop Services: Session has been disconnected: "
                     f"User: {USER} Session ID: 2 Source Network Address: {LAN_PEER}")},
        ],
        "smbSessions": [
            {"clientIp": LAN_PEER, "clientUser": f"{HOST}\\sam", "numOpens": 2,
             "secondsIdle": 41, "sessionId": "1099511627801", "onZt": False},
        ],
        "smbOpenFiles": [
            {"path": "C:\\Shares\\Projects\\budget-2026.xlsx", "clientUser": f"{HOST}\\sam",
             "clientIp": LAN_PEER},
            {"path": "C:\\Shares\\Projects\\", "clientUser": f"{HOST}\\sam", "clientIp": LAN_PEER},
        ],
        "smbShares": [
            {"name": "ADMIN$", "path": "C:\\Windows", "type": "FileSystemDirectory", "special": True},
            {"name": "C$", "path": "C:\\", "type": "FileSystemDirectory", "special": True},
            {"name": "IPC$", "path": "", "type": "InterprocessCommunication", "special": True},
            {"name": "Projects", "path": "C:\\Shares\\Projects", "type": "FileSystemDirectory",
             "special": False},
        ],
        "userSessions": [
            {"user": USER, "type": "Interactive", "typeNum": 2, "startTime": ago(410),
             "logonId": "481122"},
        ],
        "logonSessions": [
            {"account": USER, "typeNum": 2, "type": "Interactive", "startTime": ago(410),
             "logonId": "481122"},
            {"account": USER, "typeNum": 2, "type": "Interactive", "startTime": ago(410),
             "logonId": "481160"},
            {"account": USER, "typeNum": 10, "type": "RemoteInteractive (RDP)",
             "startTime": ago(12), "logonId": "9120447"},
            {"account": f"{HOST}\\sam", "typeNum": 3, "type": "Network", "startTime": ago(27),
             "logonId": "8807310"},
        ],
        "firewall": [
            {"profile": name, "enabled": True, "inbound": "NotConfigured",
             "effectiveInbound": "BlockInbound", "outbound": "NotConfigured"}
            for name in ("Domain", "Private", "Public")
        ],
        "firewallOwners": [], "firewallOwnersRead": True,
        "firewallServices": {"mpssvc": "Running", "BFE": "Running"},
        "firewallActiveProfiles": ["Private", "Public"],
        "firewallAllowPorts": firewall_ports,
        "firewallAllowPrograms": [],
        "firewallAllowOther": [],
        "firewallUnclassified": [],
        "firewallOwnedProfiles": [],
        "firewallWideAllows": firewall_wide,
        "firewallUdpAllowPorts": [
            {"port": 1194, "lo": 1194, "hi": 1194, "profiles": ["Private"], "rule": "OpenVPN server",
             "program": "", "owned": False, "remoteAddresses": ["Any"]},
        ],
        "firewallUdpAllowPrograms": [],
        "firewallUdpAllowOther": [],
        "firewallUdpOwnedProfiles": [],
        "firewallRulesTotal": len(firewall_ports) + len(firewall_wide),
        "firewallRulesScanned": bool(include_firewall_rules),
        "auditPass": bool(include_firewall_rules),
        "portProxies": [],
        "auditPolicy": {"logonSuccess": True, "logonFailure": True},
        "dynamicPortStart": 49152,
        # Read by the VPN detection. Dashboards that do not know these keys
        # ignore them.
        "netAdapters": [
            {"name": "Ethernet", "description": "Generic Gigabit Ethernet Adapter",
             "status": "Up", "ifIndex": 12, "ips": [LAN_IP], "defaultRoute": True},
            {"name": "Wi-Fi", "description": "Generic Wireless Network Adapter",
             "status": "Disconnected", "ifIndex": 17, "ips": [], "defaultRoute": False},
            {"name": f"ZeroTier One [{NWID}]", "description": "ZeroTier Virtual Port",
             "status": "Up", "ifIndex": 23, "ips": [ZT_IP], "defaultRoute": False},
            {"name": "wg-demo", "description": "WireGuard Tunnel",
             "status": "Up", "ifIndex": 31, "ips": [WG_IP], "defaultRoute": True},
            {"name": "Tailscale", "description": "Tailscale Tunnel",
             "status": "Disconnected", "ifIndex": 34, "ips": [], "defaultRoute": False},
        ],
        "vpnConnections": [
            {"name": "Office VPN", "server": "vpn.example.net", "status": "Disconnected",
             "tunnelType": "Ikev2", "allUsers": False},
        ],
        "runningServices": [
            {"name": "Dnscache", "displayName": "DNS Client"},
            {"name": "LanmanServer", "displayName": "Server"},
            {"name": "mpssvc", "displayName": "Windows Defender Firewall"},
            {"name": "Tailscale", "displayName": "Tailscale"},
            {"name": "TermService", "displayName": "Remote Desktop Services"},
            {"name": "WireGuardTunnel$wg-demo", "displayName": "WireGuard Tunnel: wg-demo"},
            {"name": "ZeroTierOneService", "displayName": "ZeroTier One"},
            {"name": "OpenVPNService", "displayName": "OpenVPNService"},
        ],
        # OpenVPN and WireGuard, read from their own configuration. A server
        # that starts with Windows and answers on its control port from the
        # network, a client config that is not in use, and the WireGuard
        # tunnel above with its one peer.
        "openvpnConfigs": [
            # each kept line as its words, as the collector splits them
            {"folder": "auto", "name": "home-server", "file": "home-server.ovpn",
             "tooBig": False, "unreadable": False,
             "lines": [["mode", "server"], ["tls-server"], ["port", "1194"], ["proto", "udp"],
                       ["dev", "tun"], ["client-to-client"], ["management", "0.0.0.0", "7505"]],
             "blocks": ["ca", "cert", "key", "dh"]},
            {"folder": "user", "name": "travel", "file": "travel.ovpn",
             "tooBig": False, "unreadable": False,
             "lines": [["client"], ["dev", "tun"], ["proto", "udp"], ["nobind"],
                       ["redirect-gateway", "def1"], ["remote", "vpn.example.net", "1194"]],
             "blocks": ["ca", "cert", "key", "tls-crypt"]},
            {"folder": "system", "name": "office", "file": "office\\office.ovpn",
             "tooBig": False, "unreadable": False,
             "lines": [["dev", "tun"], ["config"]], "blocks": []},
        ],
        "openvpnAutoStart": True,
        "openvpnProcesses": [
            {"pid": 4410, "path": f"{OPENVPN}\\bin\\openvpn.exe",
             "commandLine": (f'"{OPENVPN}\\bin\\openvpn.exe" --config '
                             f'"{OPENVPN}\\config-auto\\home-server.ovpn" --service ovpn_demo 0')},
        ],
        "wireguardTunnels": [{"name": "wg-demo", "status": "Running", "startType": "Automatic"}],
        "wgShow": {
            "listen-port": [["wg-demo", "51820"]],
            "endpoints": [["wg-demo", WG_KEY, f"{WG_PEER}:51820"]],
            "allowed-ips": [["wg-demo", WG_KEY, "0.0.0.0/0"]],
            "latest-handshakes": [["wg-demo", WG_KEY, str(int(now.timestamp()) - 75)]],
            "persistent-keepalive": [["wg-demo", WG_KEY, "25"]],
        },
    }


def history_events(now: datetime | None = None) -> list[dict]:
    """Older alerts for the alert history, oldest first: the same source came back."""
    now = now or datetime.now().astimezone()
    return [
        {"key": f"conn:{PEER_IDLE}:22", "severity": "critical", "kind": "zt-inbound",
         "title": "ZeroTier peer connected to SSH",
         "detail": f"{PEER_IDLE} is connected to your SSH on ZeroTier IP {ZT_IP} (process: sshd)",
         "source": PEER_IDLE,
         "meta": {"port": 22, "service": "SSH", "proc": "sshd", "nwid": NWID, "local": ZT_IP},
         "ts": (now - timedelta(days=2, hours=3)).isoformat(), "new": True},
        {"key": f"fail:remote:{KNOCKER}:0", "severity": "warning", "kind": "failed-logon",
         "title": f"3 failed sign-in attempts from {KNOCKER}",
         "detail": f"{KNOCKER} failed to sign in as Administrator, admin.",
         "source": KNOCKER,
         "meta": {"count": 3, "users": ["Administrator", "admin"], "ztNwid": None,
                  "origin": "remote", "logonType": "Network"},
         "ts": (now - timedelta(days=1, hours=1)).isoformat(), "new": True},
    ]


# --------------------------------------------------------------------- fakes
class FakeFirewall:
    """Stands in for ztmon/block.py: the same answers, kept in memory."""

    def __init__(self, validate, rule_name):
        self._validate = validate
        self._rule_name = rule_name
        self._rules: dict[str, dict] = {}
        self._lock = threading.Lock()

    def block(self, ip, reason: str = "", protected: set[str] | None = None) -> dict:
        ip = self._validate(ip, protected)    # the real refusals still apply
        note = reason if isinstance(reason, str) else ""
        note = " ".join(note.split())[:200] or "blocked from the ZeroTier Sentinel dashboard"
        with self._lock:
            self._rules[ip] = {"ip": ip, "rule": self._rule_name(ip), "enabled": True,
                               "description": note}
        return {"ip": ip, "rule": self._rule_name(ip)}

    def unblock(self, ip) -> dict:
        ip = self._validate(ip)
        with self._lock:
            self._rules.pop(ip, None)
        return {"ip": ip, "rule": self._rule_name(ip)}

    def list_blocks(self) -> list[dict]:
        with self._lock:
            return [dict(rule) for rule in self._rules.values()]


def _rule(name, display, profile, protocol="Any", ports=("Any",), program="",
          remote=("Any",), group="", group_id="", source="Local", owned=False,
          edge="Block", state="") -> dict:
    """One rule as ztmon/firewall.py's PowerShell reports it."""
    return {"name": name, "displayName": display, "group": group, "groupId": group_id,
            "enabled": True, "profile": profile, "source": source, "owned": owned,
            "known": True, "protocol": protocol, "localPorts": list(ports),
            "program": program, "remote": list(remote), "localAddress": ["Any"], "edge": edge,
            "programState": state or ("ok" if program not in ("", "System") else "")}


# Invented rules for the Firewall card. The first three are the ones the
# demo's findings point at.
DEMO_RULES = [
    _rule("{5D0C7A11-0000-4000-8000-00000000DEM0}", "Demo Media Server", "Private, Public"),
    _rule("DemoAllowPing4", "Allow ping (ICMPv4-In)", "Public", protocol="ICMPv4"),
    _rule("RemoteDesktop-UserMode-In-TCP", "Remote Desktop - User Mode (TCP-In)", "Any",
          protocol="TCP", ports=("3389",), program=_PATHS["svchost"],
          group="Remote Desktop", group_id="@FirewallAPI.dll,-28752"),
    _rule("DemoGameServer-In", "Demo Game Server", "Public", protocol="TCP", ports=("27015",),
          program="C:\\Games\\Demo\\server.exe", state="replaceable", edge="Allow"),
    _rule("FPS-SMB-In-TCP", "File and Printer Sharing (SMB-In)", "Private", protocol="TCP",
          ports=("445",), program="System", remote=("LocalSubnet",),
          group="File and Printer Sharing", group_id="@FirewallAPI.dll,-28502"),
    _rule("CoreNet-DHCP-In", "Core Networking - Dynamic Host Configuration Protocol (DHCP-In)",
          "Any", protocol="UDP", ports=("68",), program=_PATHS["svchost"],
          group="Core Networking", group_id="@FirewallAPI.dll,-25000"),
    _rule("DemoPolicyAgent-In", "Demo Remote Agent (company policy)", "Domain", protocol="TCP",
          ports=("8443",), source="GroupPolicy"),
    _rule("ICS-DNS-In", "Internet Connection Sharing (DNS-In)", "Any", protocol="UDP",
          ports=("53",), group="Internet Connection Sharing", source="Dynamic"),
]


class FakeRules:
    """Stands in for the PowerShell half of ztmon/firewall.py, in memory."""

    def __init__(self):
        self._rules = {r["name"]: dict(r) for r in DEMO_RULES}
        self._lock = threading.Lock()

    def read(self, names: list[str]) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._rules.values() if r["enabled"] or r["name"] in names]

    def switch(self, name: str, on: bool) -> None:
        from ztmon.firewall import FirewallError
        with self._lock:
            rule = self._rules.get(name)
            if rule is None or rule["source"] != "Local":
                raise FirewallError("that rule is not in this PC's own firewall settings")
            rule["enabled"] = bool(on)


class FakeToasts:
    """Stands in for the Windows notification: remembers and prints it."""

    def __init__(self, echo: bool = True):
        self.shown: list[tuple[str, str]] = []
        self.echo = echo

    def __call__(self, title: str, message: str) -> bool:
        self.shown.append((str(title), str(message)))
        del self.shown[:-50]
        if self.echo:
            try:
                # the titles start with an emoji a Windows console may not print
                plain = str(title).encode("ascii", "ignore").decode("ascii").strip()
                print(f"  [notification, not raised] {plain}", flush=True)
            except (OSError, ValueError):
                pass
        return True


class NoChildProcess(subprocess.Popen):
    """Replaces subprocess.Popen: the demo may not start any program."""

    def __init__(self, *args, **kwargs):
        raise RuntimeError("the demo server does not start other programs")


def refuse_powershell(*args, **kwargs):
    raise RuntimeError("the demo server does not run PowerShell")


def patches(echo_toasts: bool = True) -> list[tuple[object, str, object]]:
    """(module, attribute, replacement) for everything that could touch the PC.

    Returned instead of applied so the tests can install the same set through
    pytest's monkeypatch and have it undone afterwards.
    """
    import sentinel_app
    from ztmon import block, core, threat
    from ztmon import firewall as rules_module

    started = datetime.now().astimezone()

    def fake_collector(lookback_minutes: int = 1440, max_events: int = 400,
                       timeout: int | None = None, include_firewall_rules: bool = False) -> dict:
        return core.normalise_snapshot(
            build_snapshot(started=started, include_firewall_rules=include_firewall_rules))

    firewall = FakeFirewall(block.validate, block.rule_name)
    rules = FakeRules()
    toasts = FakeToasts(echo=echo_toasts)
    return [
        (core, "run_collector", fake_collector),
        (block, "block", firewall.block),
        (block, "unblock", firewall.unblock),
        (block, "list_blocks", firewall.list_blocks),
        (rules_module, "_read_rules", rules.read),
        (rules_module, "_switch_rule", rules.switch),
        (threat, "toast", toasts),
        (sentinel_app, "toast", toasts),
        # Nothing above should reach these any more; if something does, it fails.
        (core, "run_powershell", refuse_powershell),
        (block, "run_powershell", refuse_powershell),
        (rules_module, "run_powershell", refuse_powershell),
        (threat, "run_powershell", refuse_powershell),
        (subprocess, "Popen", NoChildProcess),
    ]


# Invented answers for the demo's pretend AI helper. No model is asked.
DEMO_ANSWERS = {
    "summary": ("1. FIRST: 203.0.113.45 is guessing passwords for Administrator and admin, and a "
                "ZeroTier peer is connected to Remote Desktop. Block the guesser and check who the "
                "peer is.\n2. PATTERNS: the same address tried three times yesterday.\n"
                "3. LIKELY BENIGN: the blank-password check by Edge and the ping rule."),
    "": ("1. WHAT IT MEANS: this is invented demo text, standing in for the AI's answer.\n"
         "2. HOW WORRIED TO BE: low - nothing in the demo is real.\n"
         "3. WHAT TO CHECK: the other findings on this page.\n"
         "4. WHAT TO DO: nothing."),
}


def demo_advisor(app_module, stop: threading.Event) -> None:
    """A pretend AI helper: checks in like the real one and answers with invented text."""
    preset = "claude"
    while not stop.wait(1.5):
        with app_module._ai_lock:
            if app_module._advisor_wanted:
                preset = app_module._advisor_wanted
                app_module._advisor_wanted = None
            app_module._advisor_seen.update({"at": time.time(), "enabled": True, "preset": preset,
                                             "provider": preset, "error": None})
            waiting = [q for q in app_module._questions.values() if q["state"] == "waiting"]
        for question in waiting[:1]:
            text = DEMO_ANSWERS.get(question["key"], DEMO_ANSWERS[""])
            with app_module._ai_lock:
                question.update(state="answered", text=text, provider=preset,
                                answered=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
                if question["key"] == "summary":
                    app_module._advice = {"text": text, "provider": preset,
                                          "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


def main() -> None:
    ap = argparse.ArgumentParser(description="ZeroTier Sentinel demo server (invented data)")
    ap.add_argument("--port", type=int, default=5155, help="sentinel dashboard (default 5155)")
    ap.add_argument("--sessions-port", type=int, default=5156,
                    help="sessions dashboard (default 5156)")
    ap.add_argument("--real-ai", action="store_true",
                    help="leave the questions to a real advisor.py instead of the pretend one")
    args = ap.parse_args()

    # The state folder must be chosen before the program is imported.
    data = Path(tempfile.mkdtemp(prefix="ztsentinel-demo-"))
    atexit.register(shutil.rmtree, data, ignore_errors=True)
    os.environ["ZTSENTINEL_DATA"] = str(data)
    sys.path.insert(0, str(ROOT))

    import sentinel_app
    import sessions_app
    from ztmon import core, web

    if data != core.DATA:
        sys.exit("refusing to start: the program is not using the temporary state folder")
    for module, name, replacement in patches():
        setattr(module, name, replacement)

    # Take both ports before anything else, and share them with nobody.
    sockets = {}
    for port in (args.port, args.sessions_port):
        try:
            sockets[port] = web.listen_socket(port)
        except OSError:
            sys.exit(f"something is already listening on 127.0.0.1:{port}; choose another port")

    for event in history_events():
        core.append_event(event)

    print("Demo server: invented data only. Nothing is read from or changed on this PC.")
    print(f"State folder: {data}")
    key = web.protect(sentinel_app.app, args.port)
    web.protect(sessions_app.app, args.sessions_port, key=key)

    def print_links() -> None:
        # Each link signs one browser in, once, within a minute.
        print(f"ZeroTier Sentinel: {web.ticket_url(key, args.port)}")
        print(f"Active Sessions Monitor: {web.ticket_url(key, args.sessions_port)}")
        print("Press Enter for fresh sign-in links, Ctrl+C to stop.", flush=True)

    print_links()

    for app_module, port in ((sentinel_app, args.port), (sessions_app, args.sessions_port)):
        app_module.poller.interval = 5.0
        app_module.poller.start()
        threading.Thread(target=web.serve, args=(app_module.app, port, sockets[port]),
                         name=f"demo-{port}", daemon=True).start()
    if not args.real_ai:
        threading.Thread(target=demo_advisor, args=(sentinel_app, threading.Event()),
                         name="demo-advisor", daemon=True).start()
    try:
        while True:
            try:
                input()
            except EOFError:        # started without a console: just keep serving
                time.sleep(1.0)
                continue
            print_links()
    except KeyboardInterrupt:
        print("stopped")


if __name__ == "__main__":
    main()
