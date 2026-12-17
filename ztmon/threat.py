"""Intrusion-detection rules over collector snapshots, plus Windows toasts."""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from collections import Counter
from datetime import datetime, timezone

from . import core, vpn
from .core import append_event, clean_text, load_allowlist, norm_ip, run_powershell

SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1}

# Ports that mean "someone is reaching into this machine" when another host
# connects to them, with the name the dashboard uses. Each entry is the usual
# service on that port, which is not proof of what is listening there.
SENSITIVE_PORTS = {
    3389: "RDP",
    445: "SMB / file sharing",
    139: "NetBIOS",
    135: "RPC endpoint mapper",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    47001: "WinRM (local listener)",
    2179: "Hyper-V console",
    22: "SSH",
    23: "Telnet",
    21: "FTP",
    5900: "VNC",
    5800: "VNC (web)",
    5938: "TeamViewer",
    7070: "AnyDesk",
    2375: "Docker API (unencrypted)",
    2376: "Docker API (TLS)",
    47984: "Sunshine / GameStream",
    47989: "Sunshine / GameStream",
    47990: "Sunshine / GameStream",
    48010: "Sunshine / GameStream",
    1433: "MSSQL",
    1521: "Oracle database",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    11211: "Memcached",
    4000: "NoMachine / dev server",
    8888: "Jupyter / dev server",
    11434: "Ollama",
}
SENSITIVE_PORTS.update(dict.fromkeys(range(5901, 5911), "VNC"))
SENSITIVE_PORTS.update(dict.fromkeys(range(21115, 21120), "RustDesk"))

# Ports worth naming and worth an exposure note, but where a connection is
# most often a web page somebody opened on purpose. A peer on one of these is
# reported like a peer on any other port, not like a peer on Remote Desktop.
LESSER_PORTS = frozenset({4000, 8888, 11434})
# Remote control, file access, administration and data stores: a connection
# to one of these is somebody reaching in.
CONTROL_PORTS = frozenset(SENSITIVE_PORTS) - LESSER_PORTS

# Windows services that open connections between neighbours by themselves:
# Delivery Optimization, device discovery (WSD, SSDP events) and the Connected
# Devices Platform. Reporting them would raise an alert on every home network.
CHATTER_PORTS = frozenset({7680, 5357, 2869, 5040})

# Where Windows starts handing out temporary local ports unless told otherwise.
DYNAMIC_PORT_START = 49152

LOGON_TYPE_NAMES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
}
# Sign-ins that need hands on this PC's own keyboard (or its lock screen).
KEYBOARD_LOGON_TYPES = frozenset({"2", "7", "11"})
# Sign-ins a service or scheduled task on this PC makes for itself.
PROGRAM_LOGON_TYPES = frozenset({"4", "5"})
# Chromium-based browsers ask Windows whether the account's password is blank
# the first time a browser profile is used (and again after the password
# changes). Windows logs each check as a failed keyboard sign-in that names no
# account, which used to read as someone at the keyboard.
BROWSERS = frozenset({"msedge.exe", "chrome.exe", "brave.exe", "vivaldi.exe", "opera.exe",
                      "chromium.exe"})
_WINDOW_MANAGER = re.compile(r"(DWM|UMFD)-\d+", re.I)

_LOOPBACK = frozenset({"127.0.0.1", "::1"})
_LOCAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8"))
_LOCAL_V6 = tuple(ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128"))


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


_FRACTION = re.compile(r"(\.\d{6})\d+")


def event_epoch(value) -> float | None:
    """When an event happened, as seconds since 1970, or None if unreadable.

    The collector writes times with seven decimal places and an offset. A time
    without an offset is this PC's local time.
    """
    text = _FRACTION.sub(r"\1", str(value or "").strip())
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(text)
        return (when if when.tzinfo else when.astimezone()).timestamp()
    except (ValueError, OSError, OverflowError):
        return None


def _record_id(row: dict) -> int | None:
    """The event log's record number for a row, if the collector sent one."""
    value = row.get("id")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _newest(rows: list[dict]) -> tuple[int | None, float | None, str]:
    """(highest record id, latest time, that time as shown) across `rows`."""
    ids = [i for i in (_record_id(r) for r in rows) if i is not None]
    times = [t for t in (event_epoch(r.get("time")) for r in rows) if t is not None]
    shown = max((str(r.get("time") or "") for r in rows), default="")[:19].replace("T", " ")
    return (max(ids) if ids else None), (max(times) if times else None), shown


def _recent(rows: list[dict], seconds: float) -> list[dict]:
    """The rows not provably older than `seconds`. An unreadable time counts as recent."""
    cutoff = time.time() - seconds
    return [r for r in rows if (event_epoch(r.get("time")) or cutoff) >= cutoff]


# The toast script is a constant. Title and body arrive through the environment
# and are XML-escaped inside PowerShell. They must never be formatted into the
# script: alert text carries account names taken straight from the Security
# log, which a remote peer chooses, and PowerShell expands `$(...)` inside a
# double-quoted here-string - so splicing them in would let anyone who can fail
# a sign-in run commands in this elevated process.
_TOAST_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
_TOAST_SCRIPT = r"""
$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] | Out-Null
$title = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_TITLE)
$body  = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_BODY)
$doc = '<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>' + $title +
       '</text><text>' + $body + '</text></binding></visual>' +
       '<audio src="ms-winsoundevent:Notification.Looping.Alarm2" loop="false"/></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($doc)
$t = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:ZTS_TOAST_APP).Show($t)
"""


def toast(title: str, message: str) -> bool:
    """Fire a native Windows toast. Best-effort: never raises."""
    try:
        proc = run_powershell(_TOAST_SCRIPT, {
            "ZTS_TOAST_TITLE": clean_text(title, 120),
            "ZTS_TOAST_BODY": clean_text(message, 400),
            "ZTS_TOAST_APP": _TOAST_APP_ID,
        }, timeout=20)
        return proc.returncode == 0
    except Exception:
        return False


# Notifications that could not be raised, in a row. An alert nobody is shown
# is the worst failure this program can have, so the dashboard says so.
_toast_state = {"failed": 0}


def _toast_report(title: str, message: str) -> None:
    _toast_state["failed"] = 0 if toast(title, message) else _toast_state["failed"] + 1


def _toast_async(title: str, message: str) -> None:
    threading.Thread(target=_toast_report, args=(title, message), daemon=True).start()


def toast_problem() -> str | None:
    """Why alerts are not reaching the desktop right now, if they are not."""
    failed = _toast_state["failed"]
    if not failed:
        return None
    return (f"the last {failed} Windows notification{'s' if failed != 1 else ''} could not be "
            "shown - alerts are only visible on this page until that is fixed")


def zt_networks(zt_ifaces: list[dict]) -> list[
        tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]]:
    """The subnets our ZeroTier adapters sit on, with their network ids.

    Uses the prefix length Windows reports for each address. Guessing /24
    misses every peer on a /16 network, and applied to an IPv6 address it
    covers a sixteenth of the internet. Link-local ranges are skipped: every
    adapter has one and it says nothing about ZeroTier membership.
    """
    nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]] = []
    for iface in zt_ifaces:
        cidrs = [str(c) for c in (iface.get("nets") or []) if c]
        if not cidrs:
            # an older collector reports addresses only; assume the common /24
            # for IPv4 and a single host for IPv6
            cidrs = [f"{ip}/24" if ":" not in str(ip) else f"{ip}/128"
                     for ip in (iface.get("ips") or []) if ip]
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if net.is_link_local or net.is_loopback:
                continue
            nets.append((net, iface.get("nwid")))
    return nets


def zt_routed(snap: dict) -> list[dict]:
    """Subnets reached through a ZeroTier network's managed routes.

    A peer behind such a route arrives over ZeroTier from an address outside
    the adapter's own subnet. Returned in the shape of `ztInterfaces` rows so
    the same subnet test covers both. Two kinds of route are left out: a
    default route (it would make the whole internet "ZeroTier"), and one that
    contains an address this PC holds on another adapter - that network is
    attached directly, and calling its hosts ZeroTier peers would turn every
    mistyped password on the home network into a critical alert.
    """
    zt = snap.get("zt")
    networks = (zt.get("networks") or []) if isinstance(zt, dict) else []
    zt_own = _own_ips(snap.get("ztInterfaces") or [])
    elsewhere = []
    for ip in _local_ips(snap) - zt_own:
        try:
            elsewhere.append(ipaddress.ip_address(ip))
        except ValueError:
            continue
    out = []
    for network in networks:
        if not isinstance(network, dict):
            continue
        for route in network.get("routes") or []:
            target = route.get("target") if isinstance(route, dict) else route
            try:
                net = ipaddress.ip_network(str(target), strict=False)
            except ValueError:
                continue
            if net.prefixlen == 0 or net.is_link_local or net.is_loopback:
                continue
            if any(a.version == net.version and a in net for a in elsewhere):
                continue
            out.append({"nwid": network.get("nwid"), "ips": [], "nets": [str(net)]})
    return out


def _is_zt_subnet(ip: str, zt_ifaces: list[dict]) -> str | None:
    """The network id (or "zerotier") if `ip` is on one of our ZeroTier subnets."""
    try:
        addr = ipaddress.ip_address(norm_ip(ip))
    except ValueError:
        return None
    for net, nwid in zt_networks(zt_ifaces):
        if addr.version == net.version and addr in net:
            return nwid or "zerotier"
    return None


def _own_ips(zt_ifaces: list[dict]) -> set[str]:
    return {norm_ip(ip) for i in zt_ifaces for ip in (i.get("ips") or []) if ip}


def _local_ips(snap: dict) -> set[str]:
    """Every address this machine owns, ZeroTier and otherwise.

    Traffic whose remote end is one of these is the PC talking to itself. It
    reaches the SMB endpoint through the LAN address whenever something here
    enumerates the network, which is indistinguishable from a remote sign-in
    attempt unless we know the address is our own.
    """
    ips = {norm_ip(ip) for ip in (snap.get("localIps") or []) if ip}
    ips |= _own_ips(snap.get("ztInterfaces") or [])
    ips |= _LOOPBACK
    return ips


def _beyond_lan(remote: str, mine: set[str]) -> bool:
    """True if `remote` is an internet address rather than a neighbour.

    Decided from fixed private ranges, not `is_private`, whose meaning has
    changed between Python versions. An IPv6 neighbour usually has a public
    address, so one sharing a /64 with this PC counts as a neighbour.
    """
    try:
        addr = ipaddress.ip_address(remote)
    except ValueError:
        return False
    if addr.version == 4:
        return not any(addr in net for net in _LOCAL_V4)
    if any(addr in net for net in _LOCAL_V6):
        return False
    for own in mine:
        try:
            net = ipaddress.ip_network(f"{own}/64", strict=False)
        except ValueError:
            continue
        if net.version == 6 and addr in net:
            return False
    return True


def _exposed_profiles(local: str, zt_ifaces: list[dict]) -> set[str]:
    """Firewall profiles a listener bound to `local` is exposed through."""
    if local in ("0.0.0.0", "::"):
        return {i["profile"] for i in zt_ifaces if i.get("profile")}
    for i in zt_ifaces:
        if local in {norm_ip(ip) for ip in (i.get("ips") or [])} and i.get("profile"):
            return {i["profile"]}
    return set()


def remote_scope(rule: dict, snap: dict) -> tuple[bool, str]:
    """How narrowly a firewall rule limits who may connect.

    `RemoteAddress` is part of a rule's scope: one admitting a single host is
    not the exposure of one admitting anybody. Returns (is_restricted, phrase).
    A restriction only counts as narrowing if the permitted addresses are not
    reachable through ZeroTier - a rule scoped to the ZeroTier subnet itself
    restricts nothing that matters here.
    """
    addrs = [str(a).strip() for a in (rule.get("remoteAddresses") or []) if str(a).strip()]
    meaningful = [a for a in addrs if a.lower() not in ("any", "*", "")]
    if not meaningful:
        return False, "from any address"

    zt_nets = [net for net, _ in zt_networks(snap.get("ztInterfaces") or [])]
    shown = ", ".join(clean_text(a, 48) for a in meaningful[:3]) + (
        "…" if len(meaningful) > 3 else "")
    if _mostly_everyone(meaningful):
        return False, f"from {shown}, which is most of the internet"
    for a in meaningful:
        if _covers_zerotier(a, zt_nets):
            return False, f"from {shown}, which includes your ZeroTier subnet"
    return True, f"only from {shown}"


# Firewall address keywords that name a handful of infrastructure hosts. Every
# other keyword (LocalSubnet, Internet, Intranet, ...) can include a ZeroTier
# peer, so it is treated as no restriction at all.
_NARROW_KEYWORDS = {"dns", "dhcp", "wins", "defaultgateway"}


def address_blocks(spec: str) -> list:
    """The networks a firewall RemoteAddress entry names; ValueError if unclear."""
    spec = spec.strip()
    if "-" in spec:
        lo, hi = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
        try:
            return list(ipaddress.summarize_address_range(lo, hi))
        except TypeError as exc:
            raise ValueError(str(exc)) from None
    if "/" in spec:
        base, _, mask = spec.partition("/")
        if "." in mask:  # dotted netmask form, e.g. 10.0.0.0/255.0.0.0
            mask = str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
        return [ipaddress.ip_network(f"{base}/{mask}", strict=False)]
    return [ipaddress.ip_network(spec, strict=False)]


def _mostly_everyone(specs: list[str]) -> bool:
    """Do these entries together cover a large share of the internet?

    A quarter of IPv4, or as much of IPv6 as is in public use (2000::/3).
    However it is cut up, such a list is "anyone", not a restriction.
    """
    found: dict[int, list] = {4: [], 6: []}
    for spec in specs:
        try:
            for block in address_blocks(spec):
                found[block.version].append(block)
        except ValueError:
            continue
    size = {v: sum(n.num_addresses for n in ipaddress.collapse_addresses(nets))
            for v, nets in found.items()}
    return size[4] >= 1 << 30 or size[6] >= 1 << 125


def _covers_zerotier(spec: str, zt_nets: list) -> bool:
    """Could a firewall RemoteAddress entry admit a peer on a ZeroTier subnet?

    An entry is a host, a CIDR block, a `low-high` range or a keyword. Anything
    this cannot parse counts as covering ZeroTier: when in doubt the rule is
    reported as open, never as safely scoped.
    """
    spec = spec.strip()
    if spec.lower() in _NARROW_KEYWORDS:
        return False
    try:
        if "-" in spec:
            lo, hi = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
            for net in zt_nets:
                if (net.version == lo.version and lo <= net.broadcast_address
                        and hi >= net.network_address):
                    return True
            return False
        if "/" in spec:
            base, _, mask = spec.partition("/")
            if "." in mask:  # dotted netmask form, e.g. 10.0.0.0/255.0.0.0
                mask = str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
            block = ipaddress.ip_network(f"{base}/{mask}", strict=False)
        else:
            block = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return True
    return any(net.version == block.version and net.overlaps(block) for net in zt_nets)


# ------------------------------------------------------------ firewall verdict
def _on_profile(rule: dict, profile: str) -> bool:
    profs = {str(x).strip().lower() for x in (rule.get("profiles") or [])}
    return "any" in profs or profile.lower() in profs


def _covers_port(rule: dict, port: int) -> bool:
    """Does an allow-port row cover `port`? A row is one port or a `lo`-`hi` range."""
    try:
        if rule.get("lo") is not None or rule.get("hi") is not None:
            return int(rule.get("lo", -1)) <= int(port) <= int(rule.get("hi", -1))
        return int(rule.get("port", -1)) == int(port)
    except (TypeError, ValueError):
        return False


def _allow_rule_entry(port: int, profile: str, snap: dict) -> dict | None:
    """The enabled inbound Allow rule opening `port` on `profile`, if any."""
    for r in snap.get("firewallAllowPorts") or []:
        if _covers_port(r, port) and _on_profile(r, profile):
            return r
    return None


def _allow_rule_for(port: int, profile: str, snap: dict) -> str | None:
    """Name of an enabled inbound Allow rule opening `port` on `profile`."""
    hit = _allow_rule_entry(port, profile, snap)
    return (hit.get("rule") or "unnamed rule") if hit else None


def _program(value) -> str:
    """A program path in the one form rules and listeners are compared in."""
    text = str(value or "").strip().strip('"').replace("/", "\\").lower()
    return "" if text in ("any", "*") else text


def _rule_name(rule: dict) -> str:
    return clean_text(rule.get("rule") or "unnamed rule", 80)


def _profile_verdict(port: int, profile: str, snap: dict,
                     listener: dict | None) -> tuple[str | None, list[str]]:
    """What the allow rules on one profile say about one listener.

    Returns (why it is open, or None; reasons it cannot be called closed).
    A rule can admit traffic by port, by program, or by a keyword Windows
    resolves at run time. Only the first can be matched to a listener with
    certainty; the others are matched when the program that owns the listener
    is known and otherwise leave the answer open, never "blocked".
    """
    owner = _program((listener or {}).get("path"))
    doubts: list[str] = []

    def doubt(text: str) -> None:
        if text not in doubts:
            doubts.append(text)

    for r in snap.get("firewallAllowPorts") or []:
        if not (_covers_port(r, port) and _on_profile(r, profile)):
            continue
        program = _program(r.get("program"))
        label = f'{profile}: allowed by "{r.get("rule") or "unnamed rule"}"'
        if r.get("owned"):
            # confined to one Store app or one user's processes
            if not owner or "\\windowsapps\\" in owner:
                doubt(f'the rule "{_rule_name(r)}" opens this port for one app, and the '
                      "program that owns the listener could not be matched to it")
            continue
        if program and program != owner:
            if not owner:
                doubt(f'the rule "{_rule_name(r)}" opens this port for one program, and the '
                      "program that owns the listener could not be identified")
            continue
        restricted, who = remote_scope(r, snap)
        return (f"{label} ({who})" if restricted else label), doubts

    for r in snap.get("firewallAllowPrograms") or []:
        if not _on_profile(r, profile):
            continue
        program = _program(r.get("program"))
        if not owner:
            doubt("rules on this profile allow whole programs, and the program that owns "
                  "the listener could not be identified")
        elif program == owner:
            service = r.get("service")
            one_service = (owner.endswith("\\svchost.exe") if service is None
                           else str(service).strip().lower() not in ("", "any", "*"))
            if one_service:
                # svchost hosts many services; a rule for it admits one of
                # them, and the collector does not read which
                doubt(f'the rule "{_rule_name(r)}" allows one Windows service, and Windows '
                      "does not say which service owns the listener")
                continue
            restricted, who = remote_scope(r, snap)
            label = f'{profile}: "{_rule_name(r)}" allows the program that owns the listener'
            return (f"{label} ({who})" if restricted else label), doubts

    if profile in (snap.get("firewallOwnedProfiles") or []) and (
            not owner or "\\windowsapps\\" in owner):
        # any-port rules confined to one Store app or user: they open nothing
        # for an ordinary program, and cannot be matched to an unknown one
        doubt("rules on this profile open every port for single apps, and the program that "
              "owns the listener could not be told apart from them")

    for r in snap.get("firewallAllowOther") or []:
        if not _on_profile(r, profile):
            continue
        program = _program(r.get("program"))
        if program and owner and program != owner:
            continue
        doubt(f'the rule "{_rule_name(r)}" opens ports chosen at run time '
              f'({clean_text(r.get("keyword") or "keyword", 24)})')

    for r in snap.get("firewallUnclassified") or []:
        if _on_profile(r, profile):
            doubt(f'the rule "{_rule_name(r)}" could not be read')
    return None, doubts


# Where the collector keeps the rules for UDP, under the names the checks
# below read the TCP ones from.
_UDP_RULES = {"firewallAllowPorts": "firewallUdpAllowPorts",
              "firewallAllowPrograms": "firewallUdpAllowPrograms",
              "firewallAllowOther": "firewallUdpAllowOther",
              "firewallOwnedProfiles": "firewallUdpOwnedProfiles"}


def firewall_owner(snap: dict) -> dict | None:
    """The other product that has taken over the firewall, if one has.

    Windows Firewall then still says it is on and lists its rules, but applies
    none of them. Returns {"name", "state"}; state is "on", "off", "snoozed",
    "expired" or "unknown". With several, one that is on speaks for the rest.
    """
    owners = []
    for row in snap.get("firewallOwners") or []:
        state = str(row.get("state") or "").lower()
        # no quotes in the name: findings quote rule names, and are read back
        name = clean_text(str(row.get("name") or "").replace('"', "'"), 60).strip()
        owners.append({"name": name or "another program",
                       "state": state if state in ("on", "off", "snoozed", "expired") else "unknown"})
    order = {"on": 0, "unknown": 1}
    return min(owners, key=lambda o: order.get(o["state"], 2)) if owners else None


def firewall_services_down(snap: dict) -> list[str]:
    """Which of the services Windows Firewall needs are known not to be running."""
    services = snap.get("firewallServices")
    if not isinstance(services, dict):
        return []
    return [name for name in ("mpssvc", "BFE")
            if services.get(name) and str(services[name]).lower() != "running"]


def port_reachable(port: int, profiles: set[str], snap: dict,
                   listener: dict | None = None, proto: str = "tcp") -> tuple[str, str]:
    """Would a peer get through to `port`? See _windows_verdict for the rules.

    Windows Firewall's rules only settle it while Windows Firewall is the one
    filtering. When another product has taken over, nothing can be called
    blocked; "open" stays (the less safe answer) and says who decides.
    """
    status, why = _windows_verdict(port, profiles, snap, listener, proto)
    owner = firewall_owner(snap)
    if owner:
        if status == "open":
            return "open", (f"{why}; {owner['name']} has taken over the firewall and may "
                            "decide otherwise")
        return "unknown", (f"{owner['name']} has taken over the firewall, so Windows "
                           "Firewall's rules do not decide")
    if status != "open" and proto in ("tcp", "udp") and firewall_services_down(snap):
        return "open", "the Windows Firewall service is not running"
    if status == "blocked" and snap.get("firewallOwnersRead") is False:
        return "unknown", (f"Windows Firewall {why}, but Windows did not say whether another "
                           "product has taken over the firewall")
    return status, why


def lets_all_in(profile: dict) -> bool:
    """Is this profile on, but set to allow whatever no rule blocks?

    "Block all incoming" (allowRules False) wins over that setting.
    """
    action = str(profile.get("effectiveInbound") or profile.get("inbound") or "").lower()
    return (bool(profile.get("enabled")) and profile.get("allowRules") is not False
            and action.startswith("allow"))


def blocking_all(snap: dict) -> set[str]:
    """The profiles set to "block all incoming", where no Allow rule applies."""
    return {str(p.get("profile")) for p in snap.get("firewall") or []
            if p.get("enabled") and p.get("allowRules") is False}


def adapters_left_out(profile: dict) -> list[str]:
    """Network adapters this profile's firewall is switched off for.

    No quotes in the names: reasons quote rule names, and are read back.
    """
    return [clean_text(str(a).replace('"', "'"), 60)
            for a in profile.get("disabledInterfaces") or [] if str(a).strip()]


def _windows_verdict(port: int, profiles: set[str], snap: dict,
                     listener: dict | None, proto: str) -> tuple[str, str]:
    """What Windows Firewall's own settings and rules say about `port`.

    A socket bound to a ZeroTier address is not an exposure on its own — the
    firewall still decides. Returns one of "open", "blocked" or "unknown" with
    a human-readable reason. Anything we cannot verify stays "unknown" rather
    than being asserted either way: "blocked" is only said when every enabled
    allow rule on the profile was read and none of them can apply.
    `proto` is "tcp" or "udp"; the rules for each are read separately.
    """
    if proto == "udp":
        snap = dict(snap, **{tcp: snap.get(udp) or [] for tcp, udp in _UDP_RULES.items()})
    elif proto != "tcp":
        return "unknown", f"the firewall check does not cover {clean_text(proto, 8)}"
    fw = {p.get("profile"): p for p in (snap.get("firewall") or [])}
    if not fw or not profiles:
        return "unknown", "the firewall state could not be read"

    open_on = []
    doubts: list[str] = []
    rules_matter = False
    for name in sorted(profiles):
        prof = fw.get(name)
        if prof is None:
            return "unknown", f"the {name} profile could not be read"
        if not prof.get("enabled"):
            open_on.append(f"{name}: firewall off")
            continue
        left_out = adapters_left_out(prof)
        if left_out:
            # which adapter a peer would come in by is not known here
            doubts.append(f"the firewall is switched off for {', '.join(left_out[:3])}")
        if prof.get("allowRules") is False:
            continue        # "block all incoming": no rule lets anything in
        rules_matter = True
        action = str(prof.get("effectiveInbound") or prof.get("inbound") or "").lower()
        if action.startswith("allow"):
            open_on.append(f"{name}: inbound allowed by default")
            continue
        if not action.startswith("block"):
            return "unknown", f"the {name} profile reports inbound policy '{action or 'unset'}'"
        hit, why_not = _profile_verdict(port, name, snap, listener)
        if hit:
            open_on.append(hit)
        doubts.extend(d for d in why_not if d not in doubts)
    if open_on:
        return "open", "; ".join(open_on)

    where = "/".join(sorted(profiles))
    if rules_matter and not snap.get("firewallRulesScanned"):
        # every profile blocks by default, but without elevation we cannot rule
        # out a per-port exception - say so instead of guessing
        return "unknown", (f"the {where} profile blocks inbound by default, but rule-level "
                           f"exceptions need an elevated collector to verify")
    if doubts:
        return "unknown", (f"the {where} profile blocks inbound by default, but "
                           + "; ".join(doubts[:3]) + ("; …" if len(doubts) > 3 else ""))
    return "blocked", f"blocks inbound on the {where} profile"


# ----------------------------------------------------------------- connections
def listening_ports(snap: dict) -> set[int]:
    """Ports this machine accepts connections on."""
    return {c.get("lport") for c in (snap.get("tcp") or []) if c.get("state") == "Listen"}


def direction(conn: dict, listening: set[int]) -> str:
    """Classify an established connection.

    A connection is inbound when its local port is one we listen on; outbound
    connections use an ephemeral local port chosen by Windows.
    """
    return "inbound" if conn.get("lport") in listening else "outbound"


def dynamic_port_start(snap: dict) -> int:
    """The first temporary local port Windows hands out on this PC."""
    value = snap.get("dynamicPortStart")
    if isinstance(value, int) and not isinstance(value, bool) and 1024 <= value <= 65535:
        return value
    return DYNAMIC_PORT_START


def classify_connection(conn: dict, listening: set[int], classes: dict[str, dict],
                        dynamic_start: int = DYNAMIC_PORT_START) -> dict:
    """Which door an established connection used, and who opened it.

    `via` is the class of the local address (see vpn.interface_classes):
    "zt", "vpn", "lan", "virtual" or "other". `direction` is "inbound" when
    the local port is one this PC listens on. `unlistened` marks the one case
    that is inbound without a listener: over ZeroTier or a VPN, a local port
    below the temporary range facing a remote port inside it. Windows never
    picks such a local port for a connection it opens, so something here
    accepted that connection and then stopped listening - what a one-shot
    bind shell does.
    """
    local = norm_ip(conn.get("local"))
    known = classes.get(local)
    via = known["class"] if known else ("zt" if conn.get("onZt") else "other")
    lport, rport = conn.get("lport"), conn.get("rport")
    inbound = lport in listening
    unlistened = (not inbound and via in ("zt", "vpn")
                  and isinstance(lport, int) and isinstance(rport, int)
                  and 0 < lport < dynamic_start <= rport)
    return {"via": via, "product": known.get("product") if known else None,
            "direction": "inbound" if (inbound or unlistened) else "outbound",
            "unlistened": unlistened}


# ------------------------------------------------- trusted accounts' addresses
class KnownSources:
    """Where each trusted account has signed in from before.

    Trusting an account used to silence it from every address, so a stolen
    password for a trusted account was the quietest way in. Trust now covers
    the addresses the account has already used; a sign-in from a new one is
    reported once and then remembered. The trusted list itself keeps its
    format - this is a separate file beside it.
    """

    MAX_PER_ACCOUNT = 64

    def __init__(self) -> None:
        self.path = core.DATA / "trusted_sources.json"
        self.accounts: dict[str, list[str]] = {}
        self._dirty = False
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            loaded = {}
        found = loaded.get("accounts") if isinstance(loaded, dict) else None
        if isinstance(found, dict):
            for account, sources in found.items():
                if isinstance(account, str) and isinstance(sources, list):
                    self.accounts[account] = [s for s in sources if isinstance(s, str)]

    def known(self, account: str, source: str, current: set[str]) -> bool:
        """Has `account` used `source` before?

        The first time an account is looked up, every address it is signed in
        from right now is taken as known: those are the sign-ins the owner
        was looking at when they chose to trust it.
        """
        if account not in self.accounts:
            self.accounts[account] = sorted(current)[: self.MAX_PER_ACCOUNT]
            self._dirty = True
        return source in self.accounts[account]

    def learn(self, account: str, source: str) -> None:
        sources = self.accounts.setdefault(account, [])
        if source not in sources:
            sources.append(source)
            del sources[: -self.MAX_PER_ACCOUNT]
            self._dirty = True

    def save(self, trusted: set[str]) -> None:
        """Write changes; forget accounts that are no longer trusted."""
        for account in [a for a in self.accounts if a not in trusted]:
            del self.accounts[account]
            self._dirty = True
        if not self._dirty:
            return
        try:
            core._atomic_write(self.path, json.dumps({"accounts": self.accounts}, indent=2))
            core._storage("cannot write the trusted-addresses file", None)
        except OSError as exc:
            core._storage("cannot write the trusted-addresses file", exc)


class _Context:
    """What every rule needs to know about one snapshot."""

    def __init__(self, snap: dict):
        self.snap = snap
        self.allow = load_allowlist()
        self.allow_ips = {norm_ip(ip) for ip in (self.allow.get("ips") or [])}
        self.allow_users = {u.lower() for u in (self.allow.get("users") or [])}
        self.ifaces = snap.get("ztInterfaces") or []
        self.zt_ips = _own_ips(self.ifaces)          # ZeroTier addresses only
        self.mine = _local_ips(snap)                 # every address this host owns
        self.host = clean_text(snap.get("host") or "", 64).upper()
        self.machine_account = self.host + "$"
        self._zt_scope = self.ifaces + zt_routed(snap)
        # link-local neighbours seen on a ZeroTier adapter: address -> network
        self._zt_neighbours = {
            norm_ip(n.get("ip")): (n.get("nwid") or "zerotier")
            for n in (snap.get("ztNeighbors") or []) if n.get("ip")}
        self.known = KnownSources()
        # every address each account is signed in or connected from right now
        self.present: dict[str, set[str]] = {}
        for row in snap.get("netLogons") or []:
            self.at(clean_text(row.get("user") or "", 64), clean_text(norm_ip(row.get("srcIp")), 64))
        for row in snap.get("smbSessions") or []:
            self.at(clean_text(row.get("clientUser") or "?", 64),
                    clean_text(norm_ip(row.get("clientIp")) or "?", 64))

    def at(self, account: str, source: str) -> None:
        self.present.setdefault(account.lower(), set()).add(source)

    def zt_network(self, ip: str) -> str | None:
        """The ZeroTier network `ip` arrives over, if it is a ZeroTier peer."""
        return self._zt_neighbours.get(ip) or _is_zt_subnet(ip, self._zt_scope)


# Why an OpenVPN config could not be checked (vpn.UNREAD_REASONS), as said in a finding.
_UNREAD_WORDS = {
    "unreadable": "could not be opened",
    "too big": "is larger than any config needs to be (over 256 KB), so it was not read",
    "includes": "pulls in another file with `config`, which is not followed",
    "elsewhere": "is not in any of OpenVPN's config folders, so it was not read",
}


class Detector:
    """Stateful rule engine. Emits deduplicated, severity-ranked events."""

    # A finding that has been gone this long is forgotten, so the same thing
    # happening again alerts again. Without this a peer who triggered one alert
    # could come back next week in silence. The delay stops a connection that
    # flickers between passes from re-alerting each time.
    REARM_AFTER = 600.0
    # A sign-in finding stays present for as long as its events are inside the
    # lookback window, which is a day. So "present" cannot be what decides
    # whether it alerts: a newer event does, once this long has passed. Events
    # closer together than this are one burst and one alert (mounting a share
    # logs dozens of sign-ins in a second).
    REALERT_AFTER = 600.0
    # Never raise more than this many toasts in one pass; a burst of findings
    # is one incident, and the dashboard lists them all.
    MAX_TOASTS_PER_PASS = 4
    # Notes written to the history one by one in a pass. More than this is a
    # flood, and a flood is recorded as a single line: notes are cheap for a
    # peer to cause, and thousands of them bury the alerts that matter.
    MAX_NOTES_PER_PASS = 5
    # A port stays "one we listen on" for this many passes after its listener
    # was last seen, so a service restarting is not mistaken for a bind shell.
    LISTEN_MEMORY_PASSES = 15
    # How far back failures count towards "many sources" and "a burst".
    RECENT_SECONDS = 3600.0
    # A trusted account's sign-in from a new address stays on the page this long.
    NEW_SOURCE_SHOWN = 3600.0

    def __init__(self, notify: bool = True):
        self.notify = notify
        # finding key -> when it was last present
        self.seen: dict[str, float] = {}
        # finding key -> [newest event seen, when it happened, when last alerted, rank]
        self._marks: dict[str, list] = {}
        self._fresh: list[dict] = []
        self._listened: dict[int, int] = {}
        self._introduced: dict[tuple[str, str], float] = {}
        self._passes = 0

    # -- helpers ----------------------------------------------------------
    def _emit(self, out: list[dict], *, key: str, severity: str, kind: str,
              title: str, detail: str, source: str | None = None,
              meta: dict | None = None, again: bool = False) -> None:
        event: dict = {
            "key": key, "severity": severity, "kind": kind, "title": title,
            "detail": detail, "source": source, "meta": meta or {},
            "ts": _now(),
        }
        out.append(event)
        known = key in self.seen
        self.seen[key] = time.time()
        if known and not again:
            return
        event["new"] = True
        self._fresh.append(event)

    def _episode(self, key: str, rows: list[dict], severity: str, *, quiet: bool) -> bool:
        """Should a finding built from event-log rows alert again?

        Yes when it got worse, or when a newer event arrived and enough time
        has passed: since the previous event (`quiet`, for sign-ins that
        succeeded - a session that keeps re-authenticating is one episode) or
        since the last alert (for failures, so that slow, steady guessing is
        heard about every ten minutes instead of once a day).
        """
        rank = SEVERITY_RANK.get(severity, 0)
        newest_id, newest_time, _ = _newest(rows)
        order = newest_id if newest_id is not None else newest_time
        now = time.time()
        mark = self._marks.get(key) if key in self.seen else None
        if mark is None:
            self._marks[key] = [order, newest_time or now, now, rank]
            return False            # new to us: _emit alerts for it anyway
        again = rank > mark[3]
        newer = (order is not None and mark[0] is not None
                 and type(order) is type(mark[0]) and order > mark[0])
        if newer and not again:
            gap = ((newest_time or now) - mark[1]) if quiet else (now - mark[2])
            again = gap >= self.REALERT_AFTER
        if newer or mark[0] is None:
            mark[0], mark[1] = order, newest_time or now
        mark[3] = max(mark[3], rank)
        if again:
            mark[2] = now
        return again

    def _forget_stale(self) -> None:
        cutoff = time.time() - self.REARM_AFTER
        for key in [k for k, last in self.seen.items() if last < cutoff]:
            del self.seen[key]
        for key in [k for k in self._marks if k not in self.seen]:
            del self._marks[key]
        shown = time.time() - self.NEW_SOURCE_SHOWN
        for pair in [p for p, since in self._introduced.items() if since < shown]:
            del self._introduced[pair]

    def _record(self, fresh: list[dict]) -> None:
        """Write this pass's new findings to the history."""
        notes = [e for e in fresh if e["severity"] == "info"]
        keep = [e for e in fresh if e["severity"] != "info"]
        if len(notes) <= self.MAX_NOTES_PER_PASS:
            keep += notes
        else:
            kinds = Counter(e["kind"] for e in notes)
            keep.append({
                "key": "notes", "severity": "info", "kind": "summary",
                "title": f"{len(notes)} new notes in one pass",
                "detail": ("Too many to keep one by one: "
                           + ", ".join(f"{n} {kind}" for kind, n in kinds.most_common(6))
                           + ". They are listed on the dashboard while they last."),
                "source": None, "meta": {"count": len(notes), "kinds": dict(kinds)},
                "ts": _now(), "new": True,
            })
        for event in keep:
            try:
                append_event(event)
            except (OSError, ValueError, TypeError):
                pass  # a full or locked disk must not stop the alert itself

    def _notify(self, fresh: list[dict]) -> None:
        """Raise notifications for this pass, most severe first.

        Every critical finding is covered: each gets its own notification, or
        when there are too many for that, the last slot says how many more
        there are. Warnings get what is left. Sending in rule order let four
        "connected to port N" warnings use up the pass and a successful
        remote sign-in in the same pass go unannounced.
        """
        if not self.notify:
            return
        budget = self.MAX_TOASTS_PER_PASS
        for severity, mark, what in (("critical", "🚨", "critical findings"),
                                     ("warning", "⚠️", "warnings")):
            group = [e for e in fresh if e["severity"] == severity]
            if not group or budget <= 0:
                continue
            single = group if len(group) <= budget else group[: budget - 1]
            rest = group[len(single):]
            for event in single:
                _toast_async(f"{mark} {event['title']}", event["detail"])
            if rest:
                _toast_async(f"{mark} {len(rest)} more {what}",
                             "; ".join(e["title"] for e in rest[:5])
                             + ("; …" if len(rest) > 5 else "")
                             + ". Open the dashboard to see them all.")
            budget -= len(single) + (1 if rest else 0)

    def health(self, change: str, info: dict | None = None) -> dict:
        """Tell the owner the watch went blind, or can see again.

        Called by the poller once per change. A collector that keeps failing
        leaves the last findings on the page; without this, nothing says that
        the page has stopped being true.
        """
        info = info or {}
        failed = info.get("failedPasses") or 0
        seconds = info.get("blindSeconds")
        age = f" for about {max(1, round(seconds / 60))} min" if isinstance(seconds, int) else ""
        if change == "blind":
            reason = clean_text(info.get("reason") or "no reason given", 160)
            severity, title, mark = "critical", "The sentinel cannot see", "🚨"
            detail = (f"{failed} collector passes in a row failed ({reason}), so nothing new "
                      f"has been detected{age}. The dashboard is showing its last good "
                      "reading. If this does not clear by itself, run restart.ps1.")
        else:
            severity, title, mark = "info", "The sentinel can see again", "✅"
            detail = (f"A collector pass succeeded after {failed} failed ones; nothing was "
                      f"being detected{age}. The findings are current again.")
        event = {"key": f"health:{change}", "severity": severity, "kind": "sentinel-blind",
                 "title": title, "detail": detail, "source": None,
                 "meta": {"state": "blind" if change == "blind" else "recovered",
                          "failedPasses": failed, "blindSeconds": seconds},
                 "ts": _now(), "new": True}
        try:
            append_event(event)
        except (OSError, ValueError, TypeError):
            pass  # the notification below matters more than the history line
        if self.notify:
            _toast_async(f"{mark} {title}", detail)
        return event

    # -- main -------------------------------------------------------------
    def analyse(self, snap: dict) -> list[dict]:
        out: list[dict] = []
        if not snap.get("ok"):
            return out
        self._fresh = []
        self._passes += 1
        ctx = _Context(snap)

        self._connections(out, ctx)
        self._failed_sign_ins(out, ctx)
        self._sign_ins(out, ctx)
        self._file_shares(out, ctx)
        self._exposure(out, ctx)
        self._wide_rules(out, ctx)
        self._firewall_off(out, ctx)
        self._other_vpns(out, ctx)
        self._vpn_configs(out, ctx)
        self._posture(out, ctx)

        ctx.known.save(ctx.allow_users)
        self._forget_stale()
        self._record(self._fresh)
        self._notify(self._fresh)
        out.sort(key=lambda e: -SEVERITY_RANK.get(e["severity"], 0))
        return out

    # 1. Inbound connections ------------------------------------------------
    def _connections(self, out: list[dict], ctx: _Context) -> None:
        """Somebody else's machine connected to a port on this one.

        Only genuine *inbound* traffic counts: a connection whose local port
        is one we listen on. An outbound SSH session picks an ephemeral local
        port and must never be reported as someone reaching in.

        The door matters. Over ZeroTier or another VPN any inbound connection
        is reported, critical on a remote-control port. From the local
        network only the remote-control ports are, as a warning: neighbours
        talk to each other all day, and a note for every one of those
        connections is how this tool earns being switched off.
        """
        snap = ctx.snap
        now_listening = listening_ports(snap)
        for port in now_listening:
            if isinstance(port, int):
                self._listened[port] = self._passes
        for port in [p for p, last in self._listened.items()
                     if self._passes - last > self.LISTEN_MEMORY_PASSES]:
            del self._listened[port]
        listening = now_listening | set(self._listened)
        classes = vpn.interface_classes(snap)
        dynamic_start = dynamic_port_start(snap)

        for c in snap.get("tcp") or []:
            if c.get("state") != "Established":
                continue
            remote = norm_ip(c.get("remote"))
            if not remote or remote in ctx.mine or remote in ctx.allow_ips:
                continue
            how = classify_connection(c, listening, classes, dynamic_start)
            if how["direction"] != "inbound" or how["via"] not in ("zt", "vpn", "lan"):
                continue
            lport = c.get("lport")
            if lport in CHATTER_PORTS:
                continue
            svc = SENSITIVE_PORTS.get(lport)
            control = lport in CONTROL_PORTS
            label = svc or f"port {lport}"
            proc = clean_text(c.get("proc") or "?", 48)
            local = norm_ip(c.get("local"))
            via = how["via"]
            if via == "zt":
                who, where = "ZeroTier peer", f"ZeroTier IP {local}"
                sev = "critical" if control else "warning"
            elif via == "vpn":
                product = how["product"] or "another VPN"
                who, where = "VPN peer", f"{product} address {local}"
                sev = "critical" if control else "warning"
            else:
                if not control:
                    continue
                internet = _beyond_lan(remote, ctx.mine)
                who = "Internet host" if internet else "LAN host"
                where = f"address {local}"
                sev = "critical" if internet else "warning"
            title = f"{who} connected to {label}"
            detail = f"{remote} is connected to your {label} on {where} (process: {proc})"
            if how["unlistened"]:
                sev = "warning"
                title = f"{who} connected to port {lport}, which nothing listens on"
                detail = (f"{remote} has a connection to local port {lport} on {where} "
                          f"(process: {proc}), but nothing is listening there now. Windows does "
                          "not use a port that low for connections it opens itself, so a "
                          "program here accepted this one and then stopped listening.")
            self._emit(
                out,
                key=f"conn:{remote}:{lport}",
                severity=sev,
                kind="zt-inbound" if via == "zt" else "inbound",
                title=title,
                detail=detail,
                source=remote,
                meta={"port": lport, "service": svc, "proc": proc, "via": via,
                      "nwid": c.get("ztNwid"), "local": local,
                      "unlistened": how["unlistened"]},
            )

    # 2. Failed sign-ins ------------------------------------------------------
    def _failed_sign_ins(self, out: list[dict], ctx: _Context) -> None:
        """Bucket failures by where the attempt actually came from.

        A failure whose source is one of our own addresses never crossed the
        network: Windows talks to its own SMB endpoint when something here
        enumerates the LAN, and gets refused. Reporting that as an intruder is
        the mistake the "self" bucket exists to prevent.

        A failure with no source address is only "at the keyboard" if its
        logon type needs a keyboard. A network sign-in without an address is
        the opposite of harmless: all Windows kept is a workstation name the
        caller made up, so those are counted together whatever name they give.

        Nor is every keyboard-type failure a person: one asked for by a program
        outside the Windows folder is that program's doing, and is named. A web
        browser checking whether the password is blank names no account and
        cannot be a guess, so it is only ever a note.
        """
        buckets: dict[tuple[str, str], list[dict]] = {}
        for f in ctx.snap.get("failedLogons") or []:
            raw = norm_ip(f.get("srcIp"))
            ltype = clean_text(f.get("logonType"), 8)
            if raw and raw != "-":
                bucket = ("self", raw) if raw in ctx.mine else ("remote", clean_text(raw, 64))
            elif ltype in KEYBOARD_LOGON_TYPES and f.get("callerOutsideWindows") is True:
                # a program outside Windows asked; nobody was at a sign-in screen
                proc = clean_text(f.get("process") or "", 48).lower()
                blank = clean_text(f.get("user") or "", 64) in ("", "-")
                # LogonUser from a program, as the browsers' check is made
                api = clean_text(f.get("logonProcess") or "", 16).lower() == "advapi"
                bucket = ("browser", "this PC") if proc in BROWSERS and blank and api else ("program", "this PC")
            elif ltype in KEYBOARD_LOGON_TYPES:
                bucket = ("local", "this PC")
            elif ltype in PROGRAM_LOGON_TYPES or f.get("localCaller") is True:
                bucket = ("program", "this PC")
            else:
                bucket = ("unrecorded", "")
            buckets.setdefault(bucket, []).append(f)

        guessing: list[dict] = []        # recent failures that crossed the network
        guessers: set[tuple[str, str]] = set()
        for (origin, src), items in buckets.items():
            users = sorted({clean_text(i.get("user") or "", 64) or "an unknown account"
                            for i in items})
            users = ["an unknown account" if u == "-" else u for u in users]
            who = f"{', '.join(users[:4])}{'…' if len(users) > 4 else ''}"
            _, _, latest = _newest(items)
            n = len(items)
            plural = "s" if n > 1 else ""
            recent = _recent(items, self.RECENT_SECONDS)
            zt_nwid = None
            source = None
            extra: dict = {}

            if origin == "self":
                # our own address on both ends - never an intrusion signal...
                sev = "info"
                title = f"{n} self-originated sign-in failure{plural} ({src})"
                detail = (f"{src} is this PC's own address, so this is Windows authenticating "
                          f"to one of its own services as {who} and being refused — no remote "
                          f"party is involved. Latest: {latest}")
                if src in _LOOPBACK and len(recent) > 20:
                    # ...unless something on this PC is relaying them in bulk
                    sev = "warning"
                    detail = (f"{len(recent)} sign-ins as {who} failed in the last hour from "
                              f"{src}, this PC's own loopback address. A few are Windows "
                              "talking to itself; this many suggests a program here is passing "
                              "on attempts for someone else - a tunnel or port forwarder that "
                              f"hides where they really come from. Latest: {latest}")
            elif origin == "local":
                # a mistyped password is not a brute force; hold the line higher
                sev = "warning" if n >= 5 else "info"
                title = f"{n} failed sign-in attempt{plural} at the keyboard"
                detail = f"Someone at the keyboard failed to sign in as {who}. Latest: {latest}"
            elif origin == "browser":
                # names no account, so it cannot be a guess at anyone's password
                sev = "info"
                procs = sorted({clean_text(i.get("process") or "", 48) for i in items} - {"", "-"})
                title = (f"{n} blank-password check{'s' if n > 1 else ''} by a web browser "
                         f"({', '.join(procs[:3])})")
                detail = ("Browsers built on Chromium, such as Edge and Chrome, ask Windows whether "
                          "your account's password is blank the first time a browser profile is "
                          "used. Windows logs each check as a failed sign-in with no account name. "
                          "No account was named, so this was not an attempt to guess a password. "
                          f"Latest: {latest}")
                extra["process"] = procs[:3]
            elif origin == "program":
                sev = "warning" if n >= 5 else "info"
                procs = sorted({clean_text(i.get("process") or "", 48) for i in items} - {"", "-"})
                title = f"{n} failed sign-in attempt{plural} by a program on this PC"
                keyboard = any(clean_text(i.get("logonType"), 8) in KEYBOARD_LOGON_TYPES
                               for i in items)
                named = f" ({', '.join(procs[:3])})" if procs else ""
                if keyboard:
                    # a program asking Windows to check a password as if typed:
                    # could be an app's own prompt, could be guessing
                    detail = (f"A program on this PC{named} asked Windows to check a password "
                              f"for {who}, and it was wrong. If you do not recognise the program, "
                              f"find out what it is. Latest: {latest}")
                else:
                    detail = (f"A service, scheduled task or program on this PC{named} failed to "
                              f"sign in as {who}. That is usually a saved password that is out "
                              f"of date. Latest: {latest}")
            elif origin == "unrecorded":
                names = sorted({clean_text(i.get("workstation") or "", 48) for i in items}
                               - {"", "-"})
                foreign = [w for w in names if w.upper() != ctx.host]
                if foreign:
                    sev = "critical" if n >= 5 else "warning"
                else:
                    sev = "warning" if n >= 5 else "info"
                title = f"{n} failed sign-in attempt{plural}, source not recorded by Windows"
                detail = (f"{n} network sign-in{plural} as {who} failed and Windows recorded no "
                          "source address"
                          + (f". The caller gave the workstation name {', '.join(names[:3])}"
                             f"{'…' if len(names) > 3 else ''}, which the caller chooses and "
                             "which proves nothing" if names else "")
                          + f". Latest: {latest}")
                extra["workstations"] = len(names)
                guessing += recent
                if recent:
                    guessers.add((origin, src))
            else:
                zt_nwid = ctx.zt_network(src)
                trusted = src in ctx.allow_ips
                guessing += recent
                if recent:
                    guessers.add((origin, src))
                if trusted and len(recent) < 5:
                    continue        # the odd mistyped password from a trusted address
                # brute-force heuristic: many failures, or any failure over ZeroTier
                if n >= 5 or zt_nwid:
                    sev = "critical"
                elif n >= 2:
                    sev = "warning"
                else:
                    sev = "info"
                where = f"over ZeroTier ({zt_nwid})" if zt_nwid else f"from {src}"
                title = f"{n} failed sign-in attempt{plural} {where}"
                detail = f"{src} failed to sign in as {who}. Latest: {latest}"
                if trusted:
                    # trust silences an alert, not a burst
                    sev = "warning"
                    title = f"{n} failed sign-in attempt{plural} from trusted address {src}"
                    detail = (f"{src} is on your trusted list, but failed to sign in as {who} "
                              f"{len(recent)} times in the last hour, which is more than a "
                              f"mistyped password. Latest: {latest}")
                source = src

            key = f"fail:{origin}:{src}"
            self._emit(
                out,
                key=key,
                severity=sev,
                kind="failed-logon",
                title=title,
                detail=detail,
                source=source,
                meta=dict({"count": n, "users": users[:20], "ztNwid": zt_nwid, "origin": origin,
                           "logonType": LOGON_TYPE_NAMES.get(
                               str(items[0].get("logonType")),
                               clean_text(items[0].get("logonType"), 16))}, **extra),
                # a note has nobody to tell twice; it only alerts again once it is worse
                again=self._episode(key, items, sev, quiet=False) and sev != "info",
            )

        # One guess from each of many addresses is, address by address, a note.
        # Counted together it is the cheapest way to guess a password unseen
        # (an IPv6 host has billions of addresses to rotate through). A single
        # source is left to its own finding above.
        if len(guessers) >= 2 and (len(guessers) >= 3 or len(guessing) >= 10):
            users = sorted({clean_text(i.get("user") or "", 64) for i in guessing} - {"", "-"})
            _, _, latest = _newest(guessing)
            self._emit(
                out,
                key="fail:many",
                severity="critical",
                kind="failed-logon",
                title=(f"Sign-in guessing from many sources: {len(guessing)} failures "
                       f"from {len(guessers)} sources in the last hour"),
                detail=(f"{len(guessing)} network sign-ins failed in the last hour from "
                        f"{len(guessers)} different sources"
                        + (f", trying {', '.join(users[:4])}{'…' if len(users) > 4 else ''}"
                           if users else "")
                        + ". Spreading guesses over many addresses keeps each one looking "
                          "harmless. If you have just changed a password, devices still using "
                          f"the old one look like this too. Latest: {latest}"),
                source=None,
                meta={"count": len(guessing), "sources": len(guessers), "users": users[:20],
                      "ztNwid": None, "origin": "aggregate", "logonType": "Network"},
                again=self._episode("fail:many", guessing, "critical", quiet=False),
            )

    # 3. Successful sign-ins ---------------------------------------------------
    def _sign_ins(self, out: list[dict], ctx: _Context) -> None:
        """Network, cleartext and Remote Desktop sign-ins that succeeded."""
        groups: dict[tuple[str, str, str], list[dict]] = {}
        for logon in ctx.snap.get("netLogons") or []:
            src = norm_ip(logon.get("srcIp"))
            user = clean_text(logon.get("user") or "", 64)
            ltype = clean_text(logon.get("logonType"), 8)
            upper = user.upper()
            if upper in ("SYSTEM", "ANONYMOUS LOGON"):
                continue        # built-in identities, from anywhere
            if src and src != "-":
                if src in ctx.mine:
                    if ltype != "10":
                        continue    # this PC talking to itself: not remote
                    where = "tunnel"
                else:
                    where = clean_text(src, 64)
            else:
                # No address. This PC's own machine account and the window
                # manager's accounts sign in this way all day.
                if upper == ctx.machine_account or _WINDOW_MANAGER.fullmatch(upper):
                    continue
                if ltype == "8":
                    where = "local:" + (clean_text(logon.get("process") or "", 48)
                                        or "an unnamed program")
                elif ltype == "3" and logon.get("remoteCaller") is True:
                    where = "unrecorded"
                else:
                    continue
            groups.setdefault((where, user, ltype), []).append(logon)

        for where, user, _ in groups:
            ctx.at(user, where)     # "tunnel" and the like count as places too

        for (where, user, ltype), rows in groups.items():
            n = len(rows)
            _, _, when = _newest(rows)
            type_name = LOGON_TYPE_NAMES.get(ltype, ltype)
            name = user or "an unknown account"
            many = f" ({n} sign-ins; this is the latest)" if n > 1 else ""
            zt_nwid = None
            source: str | None = None
            trusted = user.lower() in ctx.allow_users
            note = ""

            if where == "tunnel":
                # Remote Desktop cannot be used from the PC it is on. A session
                # arriving from our own address came through a forwarder here.
                src = norm_ip(rows[0].get("srcIp"))
                sev = "critical"
                title = "Remote Desktop sign-in through a local tunnel"
                detail = (f"{name} signed in over Remote Desktop from {src}, which is this "
                          "PC's own address. A Remote Desktop session cannot start from the PC "
                          "it is on, so a program here is forwarding it for someone else - "
                          f"the mark of a reverse tunnel. At {when}{many}")
                if trusted:
                    note = " The account is trusted, but that does not cover Remote Desktop."
            elif where.startswith("local:"):
                proc = where[6:]
                sev = "warning"
                title = f"Cleartext sign-in SUCCEEDED as {name}"
                detail = (f"{type_name} logon through {proc} on this PC, with no source "
                          "address recorded. A password sign-in over SSH or HTTP basic "
                          f"authentication looks like this. At {when}{many}")
            elif where == "unrecorded":
                names = sorted({clean_text(r.get("workstation") or "", 48) for r in rows}
                               - {"", "-"})
                foreign = [w for w in names if w.upper() != ctx.host]
                sev = "warning" if foreign else "info"
                title = f"Network sign-in SUCCEEDED as {name}, source not recorded by Windows"
                detail = ("A network sign-in succeeded and Windows recorded no source address"
                          + (f". The caller gave the workstation name {', '.join(names[:3])}, "
                             "which the caller chooses" if names else "")
                          + f". At {when}{many}")
            else:
                if where in ctx.allow_ips:
                    continue
                source = where
                zt_nwid = ctx.zt_network(where)
                is_rdp = ltype == "10"
                sev = "critical" if (is_rdp or zt_nwid) else "warning"
                title = f"Remote sign-in SUCCEEDED as {name}"
                detail = (f"{type_name} logon from {where}"
                          + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")
                          + f" at {when}{many}")
                if user.upper() == ctx.machine_account:
                    detail += (". That is this PC's own machine account, used from an address "
                               "that is not this PC's")
                if trusted and is_rdp:
                    note = " The account is trusted, but that does not cover Remote Desktop."

            if trusted and not note:
                account = user.lower()
                pair = (account, where)
                if ctx.known.known(account, where, ctx.present.get(account, set())) \
                        and pair not in self._introduced:
                    continue        # a trusted account, from where it has been before
                ctx.known.learn(account, where)
                self._introduced.setdefault(pair, time.time())
                title = f"Trusted account {name} signed in from a new address"
                note = (" The account is trusted from the addresses it has used before; this "
                        "one is new, and is remembered from now on.")

            key = f"logon:{where}:{user}:{ltype}"
            self._emit(
                out,
                key=key,
                severity=sev,
                kind="remote-logon",
                title=title,
                detail=detail + note,
                source=source,
                meta={"user": user, "logonType": type_name, "ztNwid": zt_nwid, "count": n,
                      "tunnel": where == "tunnel", "trustedAccount": trusted},
                again=self._episode(key, rows, sev, quiet=True) and sev != "info",
            )

    # 4. SMB sessions (someone mounted your shares) ---------------------------
    def _file_shares(self, out: list[dict], ctx: _Context) -> None:
        for s in ctx.snap.get("smbSessions") or []:
            client = clean_text(norm_ip(s.get("clientIp")) or "?", 64)
            user = clean_text(s.get("clientUser") or "?", 64)
            if client in ctx.mine:
                continue  # this PC mounting its own share is not an intrusion
            if client in ctx.allow_ips:
                continue
            account = user.lower()
            new_address = False
            if account in ctx.allow_users:
                pair = (account, client)
                if ctx.known.known(account, client, ctx.present.get(account, set())) \
                        and pair not in self._introduced:
                    continue
                ctx.known.learn(account, client)
                self._introduced.setdefault(pair, time.time())
                new_address = True
            zt_nwid = ctx.zt_network(client)
            try:
                opens = int(s.get("numOpens") or 0)
            except (TypeError, ValueError):
                opens = 0
            self._emit(
                out,
                key=f"smb:{client}:{user}",
                severity="critical" if (zt_nwid or s.get("onZt")) else "warning",
                kind="smb-session",
                title=f"File-share session open from {client}",
                detail=(f"{user} has an SMB session with {opens} open file(s)"
                        + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")
                        + (". The account is trusted from the addresses it has used before; "
                           "this one is new, and is remembered from now on" if new_address
                           else "")),
                source=client if client != "?" else None,
                meta={"user": user, "numOpens": opens, "ztNwid": zt_nwid},
            )

    # 5. Exposure posture: sensitive ports listening on a ZT IP ---------------
    def _exposure(self, out: list[dict], ctx: _Context) -> None:
        """A listening socket is only an exposure if the firewall lets traffic in.

        Windows blocks inbound by default, so reporting every bound port as
        "any peer can reach it" cries wolf on a machine that is in fact closed.
        """
        snap, ifaces = ctx.snap, ctx.ifaces
        other = firewall_owner(snap)
        covered = bool(other and other["state"] == "on")
        for c in snap.get("tcp") or []:
            if c.get("state") != "Listen":
                continue
            local = norm_ip(c.get("local"))
            lport = c.get("lport")
            svc = SENSITIVE_PORTS.get(lport)
            if not svc:
                continue
            if local not in ctx.zt_ips and local not in ("0.0.0.0", "::"):
                continue
            # A wildcard bind only reaches ZeroTier if a ZeroTier interface
            # exists. With none joined there is no perimeter to be exposed on,
            # and saying otherwise names an interface that is not there.
            if local in ("0.0.0.0", "::") and not ifaces:
                continue
            where = ("all interfaces (incl. ZeroTier)" if local in ("0.0.0.0", "::")
                     else f"ZeroTier IP {local}")
            profiles = _exposed_profiles(local, ifaces)
            status, why = port_reachable(lport, profiles, snap, c)
            if status == "open":
                title = f"{svc} is reachable over ZeroTier"
                detail = (f"{svc} (port {lport}) is listening on {where} and the firewall "
                          f"lets it through ({why}) — any peer on your networks can reach it.")
                if other:
                    title = f"{svc} may be reachable over ZeroTier"
                    detail = (f"{svc} (port {lport}) is listening on {where}. Windows Firewall "
                              f"would let it through ({why}). Check in {other['name']} whether "
                              "it does.")
            elif status == "blocked":
                title = f"{svc} is listening, but the firewall blocks it"
                detail = (f"{svc} (port {lport}) is listening on {where}, but Windows Firewall "
                          f"{why}, so no ZeroTier peer can reach it.")
            else:
                title = f"{svc} is listening on a ZeroTier interface"
                detail = (f"{svc} (port {lport}) is listening on {where}. Reachability is "
                          f"unconfirmed: {why}.")
            self._emit(
                out,
                # a key of its own while another product decides, so that the
                # warning is raised afresh once Windows Firewall does again
                key=f"expose:{lport}:{local}:{status}" + (":covered" if covered else ""),
                severity="warning" if status == "open" and not covered else "info",
                kind="exposure",
                title=title,
                detail=detail,
                source=local,
                meta={"port": lport, "service": svc, "proc": c.get("proc"),
                      "reachable": status, "firewall": why,
                      "profiles": sorted(profiles)},
            )

    # 6. Inbound allow rules that need no invitation --------------------------
    def _wide_rules(self, out: list[dict], ctx: _Context) -> None:
        """The door being unlocked, rather than someone arriving.

        An enabled inbound Allow rule that restricts neither program nor port
        lets a peer open a connection this PC never asked for. The firewall is
        stateful, so replies to sessions *we* open never need such a rule -
        which makes every one of them worth justifying.
        """
        snap = ctx.snap
        other = firewall_owner(snap)
        for r in snap.get("firewallWideAllows") or []:
            rule_profiles = [clean_text(p, 16) for p in (r.get("profiles") or [])]
            on_public = any(p.lower() in ("public", "any") for p in rule_profiles)
            if not on_public:
                continue
            owner = str(r.get("owner") or "").strip()
            name = clean_text(r.get("rule") or r.get("name") or "an unnamed rule", 80)
            proto = clean_text(r.get("protocol") or "Any", 16)
            # An Owner SID confines the rule to one app container or user; an
            # unowned rule with no program and no port confines nothing at all.
            restricted, who = remote_scope(r, snap)
            if restricted:
                # Scoped to specific peers: the rule cannot be used by anyone
                # else, so it does not belong above the genuinely open ones.
                sev, scope = "info", (
                    f"it accepts traffic {who}, so no other peer can use it")
            elif str(proto).upper().startswith("ICMP"):
                # Ping reveals that this host exists and nothing else. Ranking it
                # with rules that carry TCP/UDP payloads would nag permanently
                # over a rule ZeroTier creates for its own reachability checks.
                sev, scope = "info", (
                    f"it only permits {proto}, so a peer can ping this PC but "
                    "cannot open a session")
            elif owner:
                sev, scope = "info", (
                    "it is confined to one app's container, so only that app can "
                    "accept the traffic")
            else:
                sev, scope = "warning", (
                    "it names no program and no port, so anything listening can "
                    "accept the traffic")
            advice = ("Switch it off in the Firewall card if nothing here needs it, or run "
                      "harden.ps1 to disable every rule like this (harden.ps1 -Undo restores "
                      "them).")
            names = {p.get("profile") for p in snap.get("firewall") or []}
            on = names if any(p.lower() == "any" for p in rule_profiles) else set(rule_profiles)
            idle = bool(other) or (bool(on) and on <= blocking_all(snap))
            if idle and not other:
                sev = "info"
                advice = ("It is not being applied now, because the firewall is set to block all "
                          "incoming connections there, but it would be again without that setting.")
            if other:
                # the rule is not applied: worth knowing, not worth a warning
                sev = "info"
                advice = (f"It is not being applied now, because {other['name']} has taken over "
                          "the firewall, but it would be again if that product were removed.")
            self._emit(
                out,
                key=(f"fwrule:{name}:{'scoped' if restricted else ('owned' if owner else 'open')}"
                     + (":idle" if idle else "")),
                severity=sev,
                kind="inbound-rule",
                title=f'Inbound allowed without a request by "{name}"',
                detail=(f'The firewall rule "{name}" permits unsolicited inbound '
                        f'{proto} traffic on the {"/".join(rule_profiles)} profile, which '
                        f"covers your ZeroTier interface — {scope}. Connections you "
                        f"open are unaffected either way. {advice}"),
                source=None,
                meta={"rule": name, "name": r.get("name"), "profiles": rule_profiles,
                      "protocol": proto, "owner": owner or None,
                      "package": r.get("package") or None,
                      "remoteAddresses": r.get("remoteAddresses") or [],
                      "remoteScope": who,
                      "scoped": bool(owner) or restricted},
            )

    # 7. Firewall disabled ------------------------------------------------------
    def _firewall_off(self, out: list[dict], ctx: _Context) -> None:
        snap = ctx.snap
        owner = firewall_owner(snap)
        covered = bool(owner and owner["state"] == "on")
        if owner:
            name, state = owner["name"], owner["state"]
            if covered:
                title = f"{name} is in charge of the firewall, not Windows Firewall"
                detail = (f"{name} has taken over the firewall and reports that it is on. Windows "
                          "Firewall still says it is on too, but its rules are not being applied, "
                          "so Block and the Firewall card's switches have no effect while that "
                          f"lasts. Set who may connect in {name} instead.")
            elif state == "unknown":
                title = f"{name} is in charge of the firewall, and whether it is on is not known"
                detail = (f"{name} has taken over the firewall, so Windows Firewall's rules are not "
                          "being applied. Windows does not say whether its own filtering is on: "
                          f"open {name} and check.")
            else:
                title = f"{name} has taken over the firewall, but is {state}"
                detail = (f"Windows Firewall's rules are not being applied because {name} has taken "
                          f"over the firewall, and {name} reports that it is {state}. Nothing may "
                          f"be filtering incoming connections. Switch {name}'s firewall on, or "
                          "remove it so that Windows Firewall takes over again.")
            self._emit(out, key=f"fw:owner:{state}", kind="firewall",
                       severity="info" if covered else "warning",
                       title=title, detail=detail, source=None,
                       meta={"problem": "other-product", "product": name, "state": state})
        # Only a note while another product covers the PC. Those notes have keys
        # of their own, so that the warning is raised afresh when it stops.
        noted = ":covered" if covered else ""
        down = firewall_services_down(snap)
        if down:
            played_down = covered and "BFE" not in down
            self._emit(out, key="fw:service" + (":covered" if played_down else ""), kind="firewall",
                       # other products filter through BFE as well
                       severity="info" if played_down else "warning",
                       title="The Windows Firewall service is not running",
                       detail=(f"Windows needs the service{'s' if len(down) > 1 else ''} "
                               f"{' and '.join(down)} to filter connections, and "
                               f"{'they are' if len(down) > 1 else 'it is'} stopped. Every port a "
                               "program listens on may be reachable. Start the service, and find "
                               "out what stopped it: malware does this."),
                       source=None, meta={"problem": "service-stopped", "services": down})
        for p in snap.get("firewall") or []:
            if not p.get("enabled"):
                self._emit(
                    out,
                    key=f"fw:{p.get('profile')}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"Firewall OFF for {p.get('profile')} profile",
                    detail="Windows Firewall is disabled for this profile, removing a key barrier to network access.",
                    source=None,
                    meta={**p, "problem": "profile-off"},
                )
            elif lets_all_in(p):
                self._emit(
                    out,
                    key=f"fw:allow:{p.get('profile')}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"The firewall lets everything in on the {p.get('profile')} profile",
                    detail=("Windows Firewall is on for this profile, but set to allow incoming "
                            "connections unless a rule blocks them. The normal setting is to block "
                            "them unless a rule allows them."),
                    source=None,
                    meta={**p, "problem": "allows-by-default"},
                )
            for adapter in (adapters_left_out(p)[:8] if p.get("enabled") else []):
                self._emit(
                    out,
                    key=f"fw:adapter:{p.get('profile')}:{adapter}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"The firewall is switched off for a network adapter ({p.get('profile')} profile)",
                    detail=(f"Windows Firewall is on for this profile, but not for the adapter "
                            f"{adapter}, so it filters nothing that arrives there. It is set under "
                            "Protected network connections in Windows Defender Firewall with "
                            "Advanced Security."),
                    source=None,
                    meta={"profile": p.get("profile"), "problem": "adapter-off",
                          "adapter": adapter},
                )

    # 8. Other VPNs and overlay networks ------------------------------------------
    def _other_vpns(self, out: list[dict], ctx: _Context) -> None:
        """Any other VPN is a second door, so say that it exists.

        One marked as expected stays quiet here; the key includes the state,
        so a VPN that was only installed alerts again the moment it connects.
        Marking a VPN as expected silences this note and nothing else:
        connections arriving over it are still reported by rule 1.
        """
        expected = set(ctx.allow.get("vpns") or [])
        for found in vpn.detect(ctx.snap):
            if found["id"] in expected:
                continue
            product, name = found["product"], found["name"]
            what = product if name == product else f'{product} ("{name}")'
            mark = 'If you expect it, mark it as expected in the "VPNs on this PC" card.'
            details = found.get("details") or {}
            if found.get("role") == "server":
                self._vpn_server(out, ctx, found, mark)
                continue
            if found.get("role") == "unknown":
                self._vpn_unread(out, found, mark)
                continue
            extra = ""
            if details.get("kind") == "wireguard":
                extra = self._wireguard_words(details)
            elif details.get("kind") == "openvpn":
                auto = [c["name"] for c in details.get("configs") or [] if c.get("autostart")]
                if auto:
                    shown = ", ".join(f'"{n}"' for n in auto[:3]) + (" and more" if len(auto) > 3 else "")
                    extra = (f" {shown} connect{'s' if len(auto) == 1 else ''} when Windows "
                             "starts, before anyone signs in.")
            if found["status"] == "connected":
                sev = "warning"
                title = f"Another VPN is connected: {product}"
                shown = ", ".join(found["ips"][:3])
                detail = (f"{what} is connected" + (f" with address {shown}" if shown else "")
                          + ". That is a second way into and out of this PC. Connections "
                            "arriving over it to this PC's services are reported; what the "
                            "VPN itself carries is not inspected"
                          + (", and it is a full tunnel: all of this PC's traffic goes through it"
                             if found["fullTunnel"] else "")
                          + f".{extra} {mark}")
            else:
                sev = "info"
                title = f"Another VPN is present but not connected: {product}"
                detail = (f"{what} is installed but not connected. Once it connects it is a "
                          f"second way into and out of this PC.{extra} {mark}")
            self._emit(
                out,
                key=f"vpn:{found['id']}:{found['status']}" + (":full" if found["fullTunnel"] else ""),
                severity=sev,
                kind="other-vpn",
                title=title,
                detail=detail,
                source=None,
                meta={"vpn": found["id"], "productId": found["productId"], "product": product,
                      "name": name, "status": found["status"], "ips": found["ips"],
                      "fullTunnel": found["fullTunnel"], "sources": found["sources"]},
            )

    @staticmethod
    def _wireguard_words(tunnel: dict) -> str:
        """What a WireGuard tunnel's own settings add to its note."""
        words = ""
        count = tunnel.get("peerCount") or 0
        if tunnel.get("running") and count:
            port = tunnel.get("listenPort")
            words += (f" It accepts {count} peer{'s' if count != 1 else ''}"
                      + (f" on UDP port {port}" if port else "")
                      + (": only that peer" if count == 1 else ": only those peers")
                      + " can connect in through it, because WireGuard ignores any machine "
                        "whose key is not on its list.")
            if any(p.get("anyAddress") for p in tunnel.get("peers") or []):
                words += (" A peer that may send from any address (as a VPN server does) can "
                          "pass on traffic from anywhere to this PC.")
        if tunnel.get("autostart"):
            words += " It starts when Windows starts, before anyone signs in."
        return words

    def _vpn_server(self, out: list[dict], ctx: _Context, found: dict, mark: str) -> None:
        """An OpenVPN config that waits for other machines to connect in."""
        cfg = found["details"]
        name, running, auto = found["name"], cfg["running"], cfg["autostart"]
        door = f'{cfg["proto"].upper()} port {cfg["port"]}' + (
            f' on {cfg["bind"]}' if cfg.get("bind") else "")
        if running:
            title, state = "This PC is running an OpenVPN server", "running"
        elif auto:
            title, state = "This PC starts an OpenVPN server when Windows starts", "auto"
        else:
            title, state = "An OpenVPN server is set up on this PC", "idle"
        profiles = {p.get("profile") for p in ctx.snap.get("firewall") or [] if p.get("profile")}
        verdict, why = port_reachable(cfg["port"], profiles, ctx.snap,
                                      {"path": cfg.get("program") or ""}, cfg["proto"])
        lets_in = ("Windows Firewall would let that port in" if firewall_owner(ctx.snap)
                   else "The firewall lets that port in")
        firewall = {
            "open": f" {lets_in} ({why}).",
            "blocked": " The firewall blocks that port at the moment, so nothing from outside "
                       "can connect yet.",
        }.get(verdict, f" Whether the firewall lets it in is not known: {why}.")
        words = [f'"{name}" waits for other machines to connect in on {door}.'
                 + ("" if running else " It is not running now.") + firewall]
        if cfg["strangersAnswered"]:
            words.append("Anyone who reaches the port gets an answer and can try to sign in; "
                         "a tls-crypt or tls-auth key would leave strangers with no answer at all.")
        else:
            words.append("Machines without its shared key get no answer.")
        words.append({
            "certificate": "Clients need a certificate.",
            "password": "Clients need only a password, not a certificate.",
            "shared key": "The other end needs the shared key.",
            "control port": "Whatever program uses its control port decides who may connect.",
            "plugin": "A plugin decides who may connect; whether it checks anyone could not be "
                      "told from here.",
            "none": "Nothing checks who connects.",
        }.get(cfg.get("clientAuth") or "", ""))
        if cfg.get("clientToClient"):
            words.append("Connected clients can also reach each other.")
        if cfg.get("duplicateCn"):
            words.append("Several clients may share one certificate.")
        if auto:
            words.append("It starts when Windows starts, before anyone signs in.")
        words.append(mark)
        self._emit(
            out,
            key=f"vpn-server:{found['id']}:{state}",
            severity="warning" if running or auto else "info",
            kind="vpn-server",
            title=title,
            detail=" ".join(w for w in words if w),
            source=None,
            meta={"vpn": found["id"], "productId": found["productId"], "product": found["product"],
                  "name": name, "running": running, "autostart": auto, "proto": cfg["proto"],
                  "port": cfg["port"], "firewall": verdict,
                  "strangersAnswered": cfg["strangersAnswered"], "clientAuth": cfg.get("clientAuth"),
                  "clientToClient": cfg.get("clientToClient") is True},
        )

    def _vpn_unread(self, out: list[dict], found: dict, mark: str) -> None:
        """An OpenVPN config whose settings could not be checked: it may be a server."""
        cfg = found["details"]
        name, running, auto = found["name"], cfg["running"], cfg["autostart"]
        reason = cfg.get("reason") if cfg.get("reason") in _UNREAD_WORDS else "unreadable"
        if running:
            title, state = "A running OpenVPN tunnel could not be checked", "running"
        elif auto:
            title, state = "An OpenVPN config that starts with Windows could not be checked", "auto"
        else:
            title, state = "An OpenVPN config on this PC could not be checked", "idle"
        what = ("It was started without a config file" if reason == "elsewhere" and not cfg["file"]
                else f'Its config "{cfg["file"] or name}" {_UNREAD_WORDS[reason]}')
        words = [what + ", so whether it waits for others to connect in is not known."]
        if cfg.get("listening"):
            words.append(f'It is waiting for packets on {", ".join(cfg["listening"][:3])}.')
        elif running:
            words.append("It is not waiting for packets on any port this PC can see.")
        if auto:
            words.append("It starts when Windows starts, before anyone signs in.")
        words.append(mark)
        self._emit(
            out,
            key=f"vpn-unread:{found['id']}:{state}:{reason}",
            severity="warning" if running or auto else "info",
            kind="vpn-unread",
            title=title,
            detail=" ".join(words),
            source=None,
            meta={"vpn": found["id"], "productId": found["productId"], "product": found["product"],
                  "name": name, "running": running, "autostart": auto, "reason": reason,
                  "listening": len(cfg.get("listening") or [])},
        )

    # 8b. OpenVPN settings that let others in -----------------------------------
    def _vpn_configs(self, out: list[dict], ctx: _Context) -> None:
        """Settings that are a way in by themselves, whoever expects the VPN.

        Marking a VPN as expected says it is meant to be there; it does not
        make a control port open to the network, or a server that checks
        nobody, any safer. These are reported regardless.
        """
        profiles = {p.get("profile") for p in ctx.snap.get("firewall") or [] if p.get("profile")}
        for cfg in vpn.openvpn_configs(ctx.snap):
            name, running = cfg["name"], cfg["running"]
            state = "running" if running else "idle"
            sev = "critical" if running else "warning"
            base = {"vpn": cfg["id"], "productId": "openvpn", "product": "OpenVPN", "name": name,
                    "running": running}
            mgmt = cfg.get("management")
            if mgmt and mgmt.get("network"):
                where = f'{mgmt["address"]}' + (f' port {mgmt["port"]}' if mgmt.get("port") else "")
                verdict, why = ("unknown", "")
                if mgmt.get("port"):
                    verdict, why = port_reachable(mgmt["port"], profiles, ctx.snap,
                                                  {"path": cfg.get("program") or ""})
                firewall = {
                    "open": f" The firewall lets it in ({why}).",
                    "blocked": " The firewall blocks it at the moment.",
                }.get(verdict, "")
                self._emit(
                    out,
                    key=f"vpn-config:{cfg['id']}:management:{state}",
                    severity=sev,
                    kind="vpn-config",
                    title="OpenVPN's control port is open to the network",
                    detail=(f'"{name}" turns on OpenVPN\'s management interface on {where}'
                            + ("" if running else " when it runs")
                            + ". Whoever reaches it controls the tunnel: they can see who is "
                              "connected, disconnect them, or shut the VPN down"
                            + ("" if mgmt.get("password") else ", and it asks for no password")
                            + "." + firewall
                            + " Bind it to 127.0.0.1 so only this PC can use it."),
                    source=None,
                    meta=dict(base, problem="management-exposed", port=mgmt.get("port"),
                              password=mgmt.get("password") is True, firewall=verdict),
                )
            if cfg["role"] == "server" and cfg.get("clientAuth") == "none":
                self._emit(
                    out,
                    key=f"vpn-config:{cfg['id']}:no-client-auth:{state}",
                    severity=sev,
                    kind="vpn-config",
                    title="An OpenVPN server on this PC lets anyone connect",
                    detail=(f'"{name}" accepts connections on {cfg["proto"].upper()} port '
                            f'{cfg["port"]} without asking for a certificate, a password or a '
                            "shared key"
                            + ("" if running else " (it is not running now)")
                            + ". Whoever reaches that port is on the VPN, and through it can "
                              "reach this PC. Require client certificates, or turn it off."),
                    source=None,
                    meta=dict(base, problem="no-client-auth", proto=cfg["proto"], port=cfg["port"]),
                )

    # 9. Things that limit what the rules above can see ------------------------
    def _posture(self, out: list[dict], ctx: _Context) -> None:
        snap = ctx.snap

        # More connections than the collector lists one by one.
        if snap.get("tcpFlood") is True:
            total = snap.get("tcpTotal")
            total = total if isinstance(total, int) and not isinstance(total, bool) else 0
            tops = []
            for row in snap.get("tcpRemoteCounts") or []:
                remote, count = norm_ip(row.get("remote")), row.get("count")
                if (remote and remote not in ctx.mine and isinstance(count, int)
                        and not isinstance(count, bool)):
                    tops.append((count, clean_text(remote, 64)))
            tops.sort(reverse=True)
            heavy = bool(tops) and (tops[0][0] >= 1000 or tops[0][0] * 5 >= max(total, 1))
            named = ", ".join(f"{remote} ({count})" for count, remote in tops[:3])
            self._emit(
                out,
                key="flood:tcp",
                severity="critical" if heavy else "warning",
                kind="conn-flood",
                title=f"Connection flood: {total} TCP connections on this PC",
                detail=(f"This PC has {total} TCP connections, far more than a desktop "
                        "normally holds"
                        + (f". Most are with {named}" if named else "")
                        + ". The collector stops listing them one by one at this point, so "
                          "findings about single connections may be incomplete until the "
                          "count drops."),
                source=None,
                meta={"count": total, "remotes": len(tops),
                      "topCount": tops[0][0] if tops else 0},
            )

        # A sign-in query that came back full has more behind it.
        capped = snap.get("logonEventsCapped")
        if isinstance(capped, dict):
            cap = capped.get("cap")
            if capped.get("failed") is True:
                self._emit(
                    out,
                    key="loglimit:failed",
                    severity="warning",
                    kind="log-limit",
                    title="More failed sign-ins than could be read",
                    detail=(f"The Security log holds at least {cap} failed sign-ins in the "
                            "period being watched, which is as many as one pass reads. The "
                            "counts shown are the newest ones only; the real numbers are "
                            "higher."),
                    source=None,
                    meta={"which": "failed", "cap": cap},
                )
            if capped.get("succeeded") is True:
                self._emit(
                    out,
                    key="loglimit:succeeded",
                    severity="info",
                    kind="log-limit",
                    title="More remote sign-ins than could be read",
                    detail=(f"The Security log holds at least {cap} network sign-ins in the "
                            "period being watched, which is as many as one pass reads. The "
                            "newest are always read, so new sign-ins still alert; the counts "
                            "shown are low."),
                    source=None,
                    meta={"which": "succeeded", "cap": cap},
                )

        # Windows not recording sign-ins makes "no failed sign-ins" mean nothing.
        policy = snap.get("auditPolicy")
        if isinstance(policy, dict):
            off = [what for key, what in (("logonFailure", "failed"), ("logonSuccess", "successful"))
                   if policy.get(key) is False]
            if off:
                self._emit(
                    out,
                    key="audit:" + "+".join(off),
                    severity="warning",
                    kind="audit-policy",
                    title=f"Windows is not recording {' or '.join(off)} sign-ins",
                    detail=(f"The audit policy on this PC does not log {' or '.join(off)} "
                            "sign-ins, so the sentinel cannot see them: no sign-in findings "
                            "here does not mean nobody tried. Turn it back on with: auditpol "
                            '/set /subcategory:"Logon" /success:enable /failure:enable'),
                    source=None,
                    meta={"failure": policy.get("logonFailure"),
                          "success": policy.get("logonSuccess")},
                )

        # A port forwarder hands a local service to whoever reaches the port.
        for proxy in snap.get("portProxies") or []:
            listen = norm_ip(proxy.get("listen")) or "*"
            if listen in _LOOPBACK:
                continue        # reachable from this PC only
            lport, cport = proxy.get("lport"), proxy.get("cport")
            target = clean_text(norm_ip(proxy.get("connect")) or "?", 64)
            shown = clean_text("every address" if listen in ("*", "0.0.0.0", "::") else listen, 64)
            svc = SENSITIVE_PORTS.get(cport) if target in ctx.mine else None
            self._emit(
                out,
                key=f"proxy:{listen}:{lport}:{target}:{cport}",
                severity="warning",
                kind="port-proxy",
                title=f"Port forwarder on port {lport} leads to {target}:{cport}",
                detail=(f"Windows is forwarding connections that arrive on port {lport} "
                        f"({shown}) to {target} port {cport}"
                        + (f", this PC's {svc}" if svc else "")
                        + ". Anyone who can reach that port reaches the service behind it, "
                          "and the service sees the connection as coming from this PC. If you "
                          "did not set this up, remove it with: netsh interface portproxy "
                          "reset"),
                source=None,
                meta={"port": lport, "targetPort": cport, "service": svc,
                      "targetIsThisPc": target in ctx.mine},
            )
